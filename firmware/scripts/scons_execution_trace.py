#!/usr/bin/env python3
"""Authoritative local execution receipts for PlatformIO/SCons actions.

PRINT_CMD_LINE_FUNC is only a verbose intent/hint.  The actual child boundary
is a wrapped SPAWN call and every accepted output is hashed by a SCons
post-action.  A dedicated final FunctionAction must call ``seal``; atexit only
closes an incomplete trace and can never create a success trailer.

These receipts improve local preproduction diagnostics.  They do not defeat a
malicious same-UID builder, so production signing still requires an immutable
hermetic builder plus independently signed builder/HSM attestation.
"""

from __future__ import annotations

import atexit
import builtins
from dataclasses import dataclass
import hashlib
import importlib.util
import inspect
import json
import marshal
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
import types
from typing import Any, Iterable


TRACE_SCHEMA = 3
MAX_RECORDS = 500_000
MAX_TRACE_BYTES = 512 * 1024 * 1024
MAX_COMMAND_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES = 128 * 1024 * 1024
MAX_RESPONSE_FILES = 256
MAX_RESPONSE_DEPTH = 16
MAX_OUTPUT_BYTES = 512 * 1024 * 1024
MAX_DIRECTORY_INPUT_ENTRIES = 100_000
HEX = frozenset("0123456789abcdef")
ACTION_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
REQUIRED_CHILD_ENVIRONMENT = frozenset(
    {
        "HOME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PYTHONHASHSEED",
        "SOURCE_DATE_EPOCH",
        "TMPDIR",
        "TZ",
    }
)
FORBIDDEN_CHILD_ENVIRONMENT_EXACT = frozenset(
    {
        "BASH_ENV",
        "CDPATH",
        "COMPILER_PATH",
        "CPATH",
        "CPLUS_INCLUDE_PATH",
        "C_INCLUDE_PATH",
        "DEPENDENCIES_OUTPUT",
        "ENV",
        "GCC_EXEC_PREFIX",
        "GLOBIGNORE",
        "LIBRARY_PATH",
        "OBJC_INCLUDE_PATH",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "SUNPRO_DEPENDENCIES",
    }
)


class SconsExecutionTraceError(RuntimeError):
    pass


class _TaggedSconsArgument(str):
    """A canonical escaped string which retains the exact pre-escape value."""

    __slots__ = ("raw",)

    def __new__(cls, raw: str) -> "_TaggedSconsArgument":
        encoded = _encode_posix_escape(raw)
        value = super().__new__(cls, encoded)
        value.raw = raw
        return value


@dataclass(frozen=True)
class RegisteredSconsAction:
    action_id: str
    action_type: str
    action_sha256: str
    display_sha256: str
    tool_kind: str | None
    prerequisite_paths: tuple[str, ...] = ()
    callable_identity_json: bytes | None = None

    def record(self) -> dict[str, object]:
        callable_identity = (
            json.loads(self.callable_identity_json)
            if self.callable_identity_json is not None
            else None
        )
        return {
            "actionId": self.action_id,
            "actionSha256": self.action_sha256,
            "actionType": self.action_type,
            "callable": callable_identity,
            "displaySha256": self.display_sha256,
            "prerequisitePaths": list(self.prerequisite_paths),
            "toolKind": self.tool_kind,
        }


@dataclass(frozen=True)
class _CommandContract:
    outputs: tuple[tuple[Path, str], ...]
    inputs: tuple[Path, ...]
    composite_executables: tuple[Path, ...] = ()
    link_libraries: tuple[tuple[str, Path | None], ...] = ()


def canonical_json_line(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        + b"\n"
    )


def _hex_digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in HEX for character in value)
    ):
        raise SconsExecutionTraceError(f"{label} must be lowercase SHA-256 hex")
    return value


def _build_binding(
    *,
    invocation_nonce: str,
    image_role: int,
    release_spec_sha256: str,
    build_context_sha256: str,
    source_manifest_sha256: str,
    toolchain_manifest_sha256: str,
    build_environment_sha256: str,
) -> dict[str, object]:
    if type(image_role) is not int or image_role not in (1, 2, 3):
        raise SconsExecutionTraceError(
            "SCons image role must be exactly 1, 2 or 3"
        )
    return {
        "buildContextSha256": _hex_digest(build_context_sha256, "build context digest"),
        "buildEnvironmentSha256": _hex_digest(
            build_environment_sha256, "build environment digest"
        ),
        "imageRole": image_role,
        "invocationNonce": _hex_digest(invocation_nonce, "invocation nonce"),
        "releaseSpecSha256": _hex_digest(release_spec_sha256, "release spec digest"),
        "sourceManifestSha256": _hex_digest(
            source_manifest_sha256, "source manifest digest"
        ),
        "toolchainManifestSha256": _hex_digest(
            toolchain_manifest_sha256, "toolchain manifest digest"
        ),
    }


def _no_controls(value: str, label: str, *, newline: bool = False) -> None:
    for character in value:
        codepoint = ord(character)
        if newline and character == "\n":
            continue
        if codepoint < 0x20 or codepoint == 0x7F:
            raise SconsExecutionTraceError(f"{label} contains a control character")


def _node_path(node: object) -> str:
    getter = getattr(node, "get_abspath", None)
    value = getter() if callable(getter) else os.fspath(node)
    if not isinstance(value, str) or not value:
        raise SconsExecutionTraceError("SCons target/source is not a text path")
    _no_controls(value, "SCons target/source path")
    return os.path.abspath(value)


def _node_paths(nodes: object) -> list[str]:
    if nodes is None:
        return []
    if isinstance(nodes, (str, bytes, os.PathLike)):
        values: Iterable[object] = (nodes,)
    else:
        try:
            values = iter(nodes)  # type: ignore[arg-type]
        except TypeError:
            values = (nodes,)
    return [_node_path(value) for value in values]


def _effective_source_paths(nodes: object) -> list[str]:
    if nodes is None:
        return []
    if isinstance(nodes, (str, bytes, os.PathLike)):
        values: Iterable[object] = (nodes,)
    else:
        try:
            values = iter(nodes)  # type: ignore[arg-type]
        except TypeError:
            values = (nodes,)
    result: list[str] = []
    for value in values:
        resolver = getattr(value, "rfile", None)
        effective = resolver() if callable(resolver) else value
        if effective is None:
            raise SconsExecutionTraceError(
                "SCons source has no effective rfile authority"
            )
        result.append(_node_path(effective))
    return result


def _read_regular(
    path: Path,
    *,
    label: str,
    maximum: int,
    private: bool,
    allowed_uids: frozenset[int] | None = None,
) -> tuple[bytes, os.stat_result]:
    try:
        before = path.lstat()
    except OSError as error:
        raise SconsExecutionTraceError(f"{label} cannot be inspected: {error}") from error
    mode = stat.S_IMODE(before.st_mode)
    owners = allowed_uids if allowed_uids is not None else frozenset({os.getuid()})
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid not in owners
        or before.st_nlink != 1
        or (mode & (0o077 if private else 0o022))
        or before.st_size < 0
        or before.st_size > maximum
    ):
        raise SconsExecutionTraceError(f"{label} is not a trusted owner regular file")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SconsExecutionTraceError(f"{label} changed identity while opening")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise SconsExecutionTraceError(f"{label} exceeds its capture bound")
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if any(getattr(opened, field) != getattr(after, field) for field in stable):
            raise SconsExecutionTraceError(f"{label} changed while being read")
        return b"".join(chunks), after
    finally:
        os.close(descriptor)


def _hash_regular(
    path: Path,
    *,
    label: str,
    maximum: int,
    private: bool,
) -> tuple[str, int, os.stat_result]:
    try:
        before = path.lstat()
    except OSError as error:
        raise SconsExecutionTraceError(f"{label} cannot be inspected: {error}") from error
    mode = stat.S_IMODE(before.st_mode)
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or (mode & (0o077 if private else 0o022))
        or before.st_size < 0
        or before.st_size > maximum
    ):
        raise SconsExecutionTraceError(f"{label} is not a trusted owner regular file")
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SconsExecutionTraceError(f"{label} changed identity while opening")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
            if total > maximum:
                raise SconsExecutionTraceError(f"{label} exceeds its capture bound")
        after = os.fstat(descriptor)
        stable = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
        )
        if total != after.st_size or any(
            getattr(opened, field) != getattr(after, field) for field in stable
        ):
            raise SconsExecutionTraceError(f"{label} changed while being hashed")
        return digest.hexdigest(), total, after
    finally:
        os.close(descriptor)


def _write_exclusive(path: Path, value: bytes) -> None:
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
        offset = 0
        while offset < len(value):
            written = os.write(descriptor, value[offset:])
            if written <= 0:
                raise SconsExecutionTraceError("short write while sealing trace evidence")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _directory_fsync(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _strict_private_directory(path: Path, label: str) -> Path:
    provided = Path(os.path.abspath(os.fspath(path)))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
        resolved_status = resolved.stat()
    except OSError as error:
        raise SconsExecutionTraceError(f"{label} is unavailable: {error}") from error
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(resolved_status.st_mode)
        or resolved_status.st_uid != os.getuid()
        or stat.S_IMODE(resolved_status.st_mode) != 0o700
    ):
        raise SconsExecutionTraceError(f"{label} must be an exact private owner directory")
    return resolved


def _strict_owned_directory(path: Path, label: str) -> Path:
    provided = Path(os.path.abspath(os.fspath(path)))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
        status = resolved.stat()
    except OSError as error:
        raise SconsExecutionTraceError(f"{label} is unavailable: {error}") from error
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(status.st_mode)
        or status.st_uid != os.getuid()
        or stat.S_IMODE(status.st_mode) & 0o022
    ):
        raise SconsExecutionTraceError(f"{label} must be an exact owner-only-write directory")
    current = resolved
    private_ancestor = False
    while True:
        ancestor = current.stat()
        if ancestor.st_uid == os.getuid() and stat.S_IMODE(ancestor.st_mode) & 0o077 == 0:
            private_ancestor = True
            break
        if current.parent == current:
            break
        current = current.parent
    if not private_ancestor:
        raise SconsExecutionTraceError(f"{label} lacks a private owner ancestor")
    return resolved


def _strict_immutable_directory(path: Path, label: str) -> Path:
    provided = Path(os.path.abspath(path))
    try:
        lexical = provided.lstat()
        resolved = provided.resolve(strict=True)
        status = resolved.stat()
    except OSError as error:
        raise SconsExecutionTraceError(f"{label} is unavailable: {error}") from error
    if (
        provided != resolved
        or stat.S_ISLNK(lexical.st_mode)
        or not stat.S_ISDIR(status.st_mode)
        or status.st_uid not in (0, os.getuid())
        or stat.S_IMODE(status.st_mode) & 0o022
    ):
        raise SconsExecutionTraceError(
            f"{label} must be a canonical root-owned or owner-owned mode-protected input"
        )
    return resolved


def _immutable_root_record(path: Path) -> dict[str, object]:
    status = path.stat()
    return {
        "localTrustClass": (
            "owner-cache-local-nonsignable"
            if status.st_uid == os.getuid()
            else "root-owned-mode-protected-local-nonsignable"
        ),
        "mode": stat.S_IMODE(status.st_mode),
        "path": str(path),
        "productionSignable": False,
        "uid": status.st_uid,
    }


def _paths_overlap(left: Path, right: Path) -> bool:
    try:
        left.relative_to(right)
        return True
    except ValueError:
        pass
    try:
        right.relative_to(left)
        return True
    except ValueError:
        return False


def _beneath(path: Path, roots: Iterable[Path], label: str) -> Path:
    normalized = Path(os.path.abspath(path))
    for root in roots:
        try:
            normalized.relative_to(root)
        except ValueError:
            continue
        try:
            if normalized.exists():
                resolved = normalized.resolve(strict=True)
                if resolved != normalized:
                    raise SconsExecutionTraceError(
                        f"{label} traverses a symbolic-link or alias"
                    )
            else:
                parent = normalized.parent.resolve(strict=True)
                if parent != normalized.parent:
                    raise SconsExecutionTraceError(
                        f"{label} parent traverses a symbolic-link or alias"
                    )
        except OSError as error:
            raise SconsExecutionTraceError(
                f"{label} parent cannot be resolved: {error}"
            ) from error
        return normalized
    raise SconsExecutionTraceError(f"{label} escapes its authorized roots")


def _strict_arguments(arguments: object) -> list[str]:
    if not isinstance(arguments, (list, tuple)) or not arguments:
        raise SconsExecutionTraceError("SCons SPAWN argv is empty or invalid")
    result: list[str] = []
    for argument in arguments:
        if (
            not isinstance(argument, str)
            or "\x00" in argument
            or "\r" in argument
            or "\n" in argument
        ):
            raise SconsExecutionTraceError("SCons SPAWN argv contains invalid text")
        result.append(argument)
    return result


def _encode_posix_escape(raw: str) -> str:
    if not isinstance(raw, str) or not raw or any(
        character in raw for character in ("\x00", "\r", "\n")
    ):
        raise SconsExecutionTraceError("SCons raw argument is invalid")
    return '"' + raw.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


def _decode_exact_posix_escape(value: str) -> str:
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        raise SconsExecutionTraceError("SCons POSIX escaped argument is not canonical")
    body = value[1:-1]
    result: list[str] = []
    index = 0
    while index < len(body):
        character = body[index]
        if character == "\\":
            index += 1
            if index >= len(body) or body[index] not in ('\\', '"', '$'):
                raise SconsExecutionTraceError("SCons POSIX escaped argument has an invalid escape")
            result.append(body[index])
        elif character in ('"', '$'):
            raise SconsExecutionTraceError("SCons POSIX escaped argument has an unescaped special")
        elif character == "`":
            raise SconsExecutionTraceError("SCons POSIX escaped argument contains substitution syntax")
        elif ord(character) < 0x20 or ord(character) == 0x7F:
            raise SconsExecutionTraceError("SCons POSIX escaped argument contains a control")
        else:
            result.append(character)
        index += 1
    raw = "".join(result)
    if not raw or _encode_posix_escape(raw) != value:
        raise SconsExecutionTraceError("SCons POSIX escaped argument is not reversible")
    return raw


def _decode_one_shell_word(value: str) -> str:
    """Decode one pinned SCons/quote_spaces word without invoking a shell."""

    if not value:
        raise SconsExecutionTraceError("SCons argument word is empty")
    result: list[str] = []
    state = "plain"
    escaped = False
    for index, character in enumerate(value):
        if ord(character) < 0x20 or ord(character) == 0x7F:
            raise SconsExecutionTraceError("SCons argument word contains a control")
        if escaped:
            if state == "double" and character not in ('$', '`', '"', '\\'):
                result.append("\\")
            result.append(character)
            escaped = False
            continue
        if state == "single":
            if character == "'":
                state = "plain"
            else:
                result.append(character)
            continue
        if character == "\\":
            escaped = True
            continue
        if state == "double":
            if character == '"':
                state = "plain"
            elif character in ("$", "`"):
                raise SconsExecutionTraceError("SCons argument word contains substitution syntax")
            else:
                result.append(character)
            continue
        if character == "'":
            state = "single"
        elif character == '"':
            state = "double"
        elif character in "$`;&|<>()*?[":
            raise SconsExecutionTraceError("SCons argument word contains active shell syntax")
        elif character == "~" and index == 0:
            raise SconsExecutionTraceError("SCons argument word contains home expansion")
        elif character == "#" and index == 0:
            raise SconsExecutionTraceError("SCons argument word contains comment syntax")
        else:
            result.append(character)
    if escaped or state != "plain" or not result:
        raise SconsExecutionTraceError("SCons argument word has incomplete quoting")
    return "".join(result)


def _decode_spawn_argument(value: str) -> str:
    if isinstance(value, _TaggedSconsArgument):
        if str(value) != _encode_posix_escape(value.raw):
            raise SconsExecutionTraceError("tagged SCons argument changed after escaping")
        return value.raw
    if value.startswith('"') and value.endswith('"'):
        # The pinned POSIX escape branch is exact and deliberately rejects
        # backtick command substitution, which SCons 4.8.1 fails to escape.
        try:
            return _decode_exact_posix_escape(value)
        except SconsExecutionTraceError:
            return _decode_one_shell_word(value)
    return _decode_one_shell_word(value)


def _decode_spawn_arguments(arguments: list[str]) -> list[str]:
    result = [_decode_spawn_argument(argument) for argument in arguments]
    if not result:
        raise SconsExecutionTraceError("SCons direct argv is empty")
    return result


def _parse_command_words(value: str) -> list[str]:
    """Parse the single, shell-free verbose command grammar used by SCons."""

    if not value or len(value.encode("utf-8")) > MAX_COMMAND_BYTES:
        raise SconsExecutionTraceError("SCons verbose command is empty or oversized")
    words: list[str] = []
    current: list[str] = []
    state = "plain"
    escaped = False
    started = False
    for character in value:
        if ord(character) < 0x20 or ord(character) == 0x7F:
            raise SconsExecutionTraceError("SCons verbose command contains a control")
        if escaped:
            if state == "double" and character not in ('$', '`', '"', '\\'):
                current.append("\\")
            current.append(character)
            escaped = False
            started = True
            continue
        if state == "single":
            if character == "'":
                state = "plain"
            else:
                current.append(character)
            started = True
            continue
        if character == "\\":
            escaped = True
            started = True
            continue
        if state == "double":
            if character == '"':
                state = "plain"
            else:
                current.append(character)
            started = True
            continue
        if character == "'":
            state = "single"
            started = True
        elif character == '"':
            state = "double"
            started = True
        elif character in " \t":
            if started:
                words.append("".join(current))
                current = []
                started = False
        elif character in ";&|<>()`":
            raise SconsExecutionTraceError("SCons verbose command contains shell syntax")
        else:
            current.append(character)
            started = True
    if escaped or state != "plain":
        raise SconsExecutionTraceError("SCons verbose command has incomplete quoting")
    if started:
        words.append("".join(current))
    if not words or any(not word for word in words):
        raise SconsExecutionTraceError("SCons verbose command is not one canonical argv")
    return words


def _resolve_program(value: str, environment: object, label: str) -> Path:
    if type(environment) is not dict:
        raise SconsExecutionTraceError(f"{label} environment is invalid")
    if os.path.isabs(value):
        candidate = value
    else:
        search = environment.get("PATH")
        if not isinstance(search, str) or not search:
            raise SconsExecutionTraceError(f"{label} lacks a bounded PATH")
        candidate = shutil.which(value, path=search)
        if candidate is None:
            raise SconsExecutionTraceError(f"{label} cannot be resolved")
    return Path(os.path.abspath(candidate))


def _executable_digest(path: Path, label: str) -> str:
    try:
        lexical = path.lstat()
        resolved = path.resolve(strict=True)
        before = resolved.stat()
    except OSError as error:
        raise SconsExecutionTraceError(f"{label} cannot be inspected: {error}") from error
    if (
        not (stat.S_ISREG(lexical.st_mode) or stat.S_ISLNK(lexical.st_mode))
        or not stat.S_ISREG(before.st_mode)
        or before.st_mode & 0o111 == 0
        or before.st_uid not in (0, os.getuid())
        or before.st_nlink < 1
        or stat.S_IMODE(before.st_mode) & 0o022
        or before.st_size <= 0
        or before.st_size > 512 * 1024 * 1024
    ):
        raise SconsExecutionTraceError(f"{label} is not a trusted executable")
    descriptor = os.open(
        resolved,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SconsExecutionTraceError(f"{label} changed identity while opening")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if any(getattr(opened, field) != getattr(after, field) for field in stable):
            raise SconsExecutionTraceError(f"{label} changed while hashing")
        return digest.hexdigest()
    finally:
        os.close(descriptor)


def _executable_authority_record(
    path: Path,
    label: str,
    authority_roots: Iterable[Path],
) -> dict[str, object]:
    lexical_path = Path(os.path.abspath(path))
    lexical_roots = [
        root for root in authority_roots if lexical_path == root or lexical_path.is_relative_to(root)
    ]
    if len(lexical_roots) != 1:
        raise SconsExecutionTraceError(
            f"{label} is not under one exact executable authority root"
        )
    lexical_root = lexical_roots[0]
    try:
        resolved_path = lexical_path.resolve(strict=True)
        resolved_roots = [
            root
            for root in authority_roots
            if resolved_path == root or resolved_path.is_relative_to(root)
        ]
        if len(resolved_roots) != 1:
            raise SconsExecutionTraceError(
                f"{label} resolves outside its executable authority roots"
            )
        resolved_root = resolved_roots[0]
        lexical_status = lexical_path.lstat()
        resolved_status = resolved_path.stat()
    except OSError as error:
        raise SconsExecutionTraceError(f"{label} authority cannot be inspected: {error}") from error
    aliases: list[dict[str, object]] = []
    current = lexical_root
    for component in lexical_path.relative_to(lexical_root).parts:
        current = current / component
        try:
            component_status = current.lstat()
        except OSError as error:
            raise SconsExecutionTraceError(
                f"{label} authority component cannot be inspected: {error}"
            ) from error
        if stat.S_ISLNK(component_status.st_mode):
            try:
                link_text = os.readlink(current)
                component_resolved = current.resolve(strict=True)
            except OSError as error:
                raise SconsExecutionTraceError(
                    f"{label} symbolic link cannot be resolved: {error}"
                ) from error
            _no_controls(link_text, f"{label} symbolic link text")
            component_roots = [
                root
                for root in authority_roots
                if component_resolved == root
                or component_resolved.is_relative_to(root)
            ]
            if len(component_roots) != 1:
                raise SconsExecutionTraceError(
                    f"{label} symbolic link escapes its executable authority roots"
                )
            aliases.append(
                {
                    "device": component_status.st_dev,
                    "inode": component_status.st_ino,
                    "linkText": link_text,
                    "mode": stat.S_IMODE(component_status.st_mode),
                    "mtimeNs": component_status.st_mtime_ns,
                    "path": str(current),
                    "resolvedAuthorityRoot": str(component_roots[0]),
                    "resolvedPath": str(component_resolved),
                    "uid": component_status.st_uid,
                }
            )
    digest = _executable_digest(lexical_path, label)
    return {
        "authorityRoot": str(lexical_root),
        "lexicalPath": str(lexical_path),
        "lexicalStat": _stat_record(lexical_status),
        "productionSignable": False,
        "resolvedAuthorityRoot": str(resolved_root),
        "resolvedPath": str(resolved_path),
        "resolvedStat": _stat_record(resolved_status),
        "sha256": digest,
        "symbolicLinks": aliases,
    }


def _shebang_record(
    path: Path,
    authorized: dict[str, dict[str, object]],
    authority_roots: Iterable[Path],
) -> dict[str, object] | None:
    resolved = path.resolve(strict=True)
    before = resolved.stat()
    descriptor = os.open(
        resolved,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SconsExecutionTraceError("SCons executable changed during shebang probe")
        value = os.read(descriptor, 4096)
        after = os.fstat(descriptor)
        if any(
            getattr(opened, field) != getattr(after, field)
            for field in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns")
        ):
            raise SconsExecutionTraceError("SCons executable changed during shebang probe")
    finally:
        os.close(descriptor)
    if not value.startswith(b"#!"):
        return None
    line = value.split(b"\n", 1)[0]
    if len(line) > 1024 or b"\r" in line or b"\x00" in line:
        raise SconsExecutionTraceError("SCons tool shebang is malformed")
    try:
        fields = line[2:].decode("ascii", "strict").strip().split()
    except UnicodeError as error:
        raise SconsExecutionTraceError("SCons tool shebang is not ASCII") from error
    if (
        len(fields) not in (1, 2)
        or not os.path.isabs(fields[0])
        or Path(fields[0]).name == "env"
    ):
        raise SconsExecutionTraceError("SCons tool shebang interpreter is indirect")
    interpreter = Path(os.path.abspath(fields[0]))
    interpreter_record = _executable_authority_record(
        interpreter,
        "SCons shebang interpreter",
        authority_roots,
    )
    if authorized.get(str(interpreter)) != interpreter_record:
        raise SconsExecutionTraceError("SCons shebang interpreter is not exactly authorized")
    return {
        "argument": fields[1] if len(fields) == 2 else None,
        "interpreter": interpreter_record,
    }


def _unlink_exact(path: Path, expected: os.stat_result) -> None:
    parent = path.parent
    descriptor = os.open(
        parent,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        current = os.stat(path.name, dir_fd=descriptor, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (expected.st_dev, expected.st_ino):
            raise SconsExecutionTraceError("SCons response changed identity before cleanup")
        os.unlink(path.name, dir_fd=descriptor)
        try:
            os.stat(path.name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise SconsExecutionTraceError("SCons response cleanup did not remove its exact file")
    finally:
        os.close(descriptor)


def _response_argument(argument: str, cwd: Path) -> Path | None:
    if not argument.startswith("@"):
        return None
    spelling = argument[1:]
    if not spelling:
        raise SconsExecutionTraceError("SCons response argument has an empty path")
    if spelling[0] in ('"', "'"):
        spelling = _decode_one_shell_word(spelling)
    elif any(character in spelling for character in " \t"):
        raise SconsExecutionTraceError("SCons response path has unquoted whitespace")
    path = Path(spelling)
    if not path.is_absolute():
        path = cwd / path
    normalized = Path(os.path.normpath(path))
    if not normalized.is_absolute():
        raise SconsExecutionTraceError("SCons response path is not canonical")
    return normalized


def _response_tokens(value: bytes) -> list[str]:
    """Parse the bounded GNU GCC/binutils response-file word grammar."""

    if (
        not value
        or len(value) > MAX_RESPONSE_BYTES
        or b"\x00" in value
        or b"\r" in value
    ):
        raise SconsExecutionTraceError("SCons response bytes have invalid framing")
    try:
        text = value.decode("utf-8", "strict")
    except UnicodeError as error:
        raise SconsExecutionTraceError("SCons response bytes are not UTF-8") from error
    tokens: list[str] = []
    current: list[str] = []
    state = "plain"
    escaped = False
    started = False
    for character in text:
        codepoint = ord(character)
        if codepoint == 0x7F or (codepoint < 0x20 and character not in " \t\n"):
            raise SconsExecutionTraceError("SCons response bytes contain a control")
        if escaped:
            if character == "\n":
                raise SconsExecutionTraceError("SCons response uses a line continuation")
            current.append(character)
            escaped = False
            started = True
            continue
        if character == "\\":
            escaped = True
            started = True
            continue
        if state == "single":
            if character == "'":
                state = "plain"
            else:
                current.append(character)
            started = True
            continue
        if state == "double":
            if character == '"':
                state = "plain"
            else:
                current.append(character)
            started = True
            continue
        if character == "'":
            state = "single"
            started = True
        elif character == '"':
            state = "double"
            started = True
        elif character in " \t\n":
            if started:
                tokens.append("".join(current))
                current = []
                started = False
        else:
            current.append(character)
            started = True
    if escaped or state != "plain":
        raise SconsExecutionTraceError("SCons response bytes have incomplete quoting")
    if started:
        tokens.append("".join(current))
    if not tokens or any(not token or "\x00" in token for token in tokens):
        raise SconsExecutionTraceError("SCons response file is empty or ambiguous")
    return tokens


def _environment_digest(environment: object) -> tuple[str, int]:
    if not isinstance(environment, dict):
        raise SconsExecutionTraceError("SCons child environment is not a dictionary")
    digest = hashlib.sha256()
    for key in sorted(environment):
        value = environment[key]
        if not isinstance(key, str) or not isinstance(value, str):
            raise SconsExecutionTraceError("SCons child environment is not normalized text")
        _no_controls(key, "SCons environment key")
        _no_controls(value, "SCons environment value")
        digest.update(key.encode("utf-8") + b"\x00" + value.encode("utf-8") + b"\x00")
    return digest.hexdigest(), len(environment)


def _normalized_child_environment(environment: object) -> dict[str, str]:
    if type(environment) is not dict or not environment:
        raise SconsExecutionTraceError(
            "SCons child environment is not an exact plain nonempty map"
        )
    normalized: dict[str, str] = {}
    for key, value in environment.items():
        if not isinstance(key, str) or not isinstance(value, str) or not key:
            raise SconsExecutionTraceError("SCons child environment is not normalized text")
        _no_controls(key, "SCons child environment key")
        _no_controls(value, "SCons child environment value")
        if (
            key in FORBIDDEN_CHILD_ENVIRONMENT_EXACT
            or key.startswith("DYLD_")
            or key.startswith("LD_")
            or (key.startswith("PYTHON") and key not in {
                "PYTHONDONTWRITEBYTECODE",
                "PYTHONHASHSEED",
                "PYTHONNOUSERSITE",
            })
        ):
            raise SconsExecutionTraceError(
                "SCons child environment contains an execution-injection variable"
            )
        normalized[key] = value
    if not REQUIRED_CHILD_ENVIRONMENT <= normalized.keys():
        raise SconsExecutionTraceError("SCons child environment lacks required sealed keys")
    if not normalized["PATH"] or not Path(normalized["HOME"]).is_absolute() or not Path(
        normalized["TMPDIR"]
    ).is_absolute():
        raise SconsExecutionTraceError("SCons child environment paths are not exact")
    epoch = normalized["SOURCE_DATE_EPOCH"]
    if (
        re.fullmatch(r"0|[1-9][0-9]{0,11}", epoch) is None
        or int(epoch) > 253_402_300_799
    ):
        raise SconsExecutionTraceError(
            "SCons SOURCE_DATE_EPOCH is not one canonical supported epoch"
        )
    if normalized["PYTHONHASHSEED"] != "0":
        raise SconsExecutionTraceError(
            "SCons PYTHONHASHSEED is not the deterministic pinned value"
        )
    return normalized


def _delegate_constant_projection(value: object, *, depth: int) -> dict[str, object]:
    """Serialize one legal code constant without marshal's reference flags."""

    if depth > 32:
        raise SconsExecutionTraceError("SCons delegate code constants are too deep")
    if value is None:
        return {"type": "none"}
    if value is Ellipsis:
        return {"type": "ellipsis"}
    if type(value) is bool:
        return {"type": "bool", "value": value}
    if type(value) is int:
        return {"type": "int", "value": str(value)}
    if type(value) is float:
        return {"type": "float", "value": value.hex()}
    if type(value) is complex:
        return {
            "imaginary": value.imag.hex(),
            "real": value.real.hex(),
            "type": "complex",
        }
    if type(value) is str:
        return {"type": "str", "value": value}
    if type(value) is bytes:
        return {"hex": value.hex(), "type": "bytes"}
    if type(value) is tuple:
        return {
            "type": "tuple",
            "value": [
                _delegate_constant_projection(item, depth=depth + 1)
                for item in value
            ],
        }
    if type(value) is frozenset:
        members = [
            _delegate_constant_projection(item, depth=depth + 1) for item in value
        ]
        return {"type": "frozenset", "value": sorted(members, key=canonical_json_line)}
    if type(value) is slice:
        return {
            "start": _delegate_constant_projection(value.start, depth=depth + 1),
            "step": _delegate_constant_projection(value.step, depth=depth + 1),
            "stop": _delegate_constant_projection(value.stop, depth=depth + 1),
            "type": "slice",
        }
    if isinstance(value, types.CodeType):
        return {"type": "code", "value": _delegate_code_projection(value, depth=depth + 1)}
    raise SconsExecutionTraceError("SCons delegate has an unsupported code constant")


def _delegate_code_projection(
    code: types.CodeType, *, depth: int = 0
) -> dict[str, object]:
    """Project the complete semantic code object deterministically.

    ``co_code`` alone omits constants, exception/line tables and nested code.
    Raw marshal bytes are also unsuitable because their internal reference and
    intern flags may differ between an imported ``.pyc`` and the same audited
    source compiled by the consumer.  This projection includes every execution-
    relevant code field while normalizing those non-semantic marshal flags.
    """

    if depth > 32:
        raise SconsExecutionTraceError("SCons delegate nested code is too deep")
    return {
        "argCount": code.co_argcount,
        "bytecodeHex": code.co_code.hex(),
        "cellvars": list(code.co_cellvars),
        "constants": [
            _delegate_constant_projection(item, depth=depth + 1)
            for item in code.co_consts
        ],
        "exceptionTableHex": code.co_exceptiontable.hex(),
        "filename": code.co_filename,
        "firstLine": code.co_firstlineno,
        "flags": code.co_flags,
        "freevars": list(code.co_freevars),
        "keywordOnlyArgCount": code.co_kwonlyargcount,
        "lineTableHex": code.co_linetable.hex(),
        "localCount": code.co_nlocals,
        "name": code.co_name,
        "names": list(code.co_names),
        "positionalOnlyArgCount": code.co_posonlyargcount,
        "qualifiedName": code.co_qualname,
        "stackSize": code.co_stacksize,
        "varnames": list(code.co_varnames),
    }


def _delegate_code_sha256(code: types.CodeType) -> str:
    return hashlib.sha256(
        b"rangelink-scons-delegate-code-v3\x00"
        + canonical_json_line(_delegate_code_projection(code))
    ).hexdigest()


def _delegate_record(function: object) -> dict[str, object]:
    module = getattr(function, "__module__", None)
    qualname = getattr(function, "__qualname__", None)
    code = getattr(function, "__code__", None)
    if (
        type(function) is not types.FunctionType
        or not isinstance(module, str)
        or not isinstance(qualname, str)
        or not isinstance(code, types.CodeType)
        or "<locals>" in qualname
        or function.__name__ == "<lambda>"
        or function.__dict__
        or function.__closure__
        or function.__defaults__ not in (None, ())
        or function.__kwdefaults__ not in (None, {})
    ):
        raise SconsExecutionTraceError("SCons SPAWN delegate identity is not stable")
    _no_controls(module, "SCons SPAWN delegate module")
    _no_controls(qualname, "SCons SPAWN delegate name")
    return {
        "codeSha256": _delegate_code_sha256(code),
        "module": module,
        "qualname": qualname,
    }


def _stat_record(status: os.stat_result) -> dict[str, object]:
    return {
        "device": status.st_dev,
        "gid": status.st_gid,
        "inode": status.st_ino,
        "mode": stat.S_IMODE(status.st_mode),
        "mtimeNs": status.st_mtime_ns,
        "nlink": status.st_nlink,
        "size": status.st_size,
        "uid": status.st_uid,
    }


def _immutable_value(value: object, *, depth: int = 0) -> object:
    if depth > 8:
        raise SconsExecutionTraceError("FunctionAction immutable metadata is too deep")
    if value is None:
        return {"type": "none", "value": None}
    if type(value) is bool:
        return {"type": "bool", "value": value}
    if type(value) is int and -(1 << 63) <= value < (1 << 63):
        return {"type": "int", "value": value}
    if type(value) is str and len(value.encode("utf-8")) <= 64 * 1024:
        _no_controls(value, "FunctionAction immutable string", newline=True)
        return {"type": "str", "value": value}
    if type(value) is bytes and len(value) <= 64 * 1024:
        return {"hex": value.hex(), "type": "bytes"}
    if type(value) is tuple and len(value) <= 256:
        return {
            "type": "tuple",
            "value": [_immutable_value(item, depth=depth + 1) for item in value],
        }
    if type(value) is frozenset and len(value) <= 256:
        items = [_immutable_value(item, depth=depth + 1) for item in value]
        return {
            "type": "frozenset",
            "value": sorted(items, key=canonical_json_line),
        }
    raise SconsExecutionTraceError("FunctionAction metadata is mutable or unsupported")


def _callable_identity(function: object) -> dict[str, object]:
    if type(function) is not types.FunctionType:
        raise SconsExecutionTraceError("registered SCons FunctionAction is not a Python function")
    module = getattr(function, "__module__", None)
    qualname = getattr(function, "__qualname__", None)
    code = getattr(function, "__code__", None)
    if (
        not isinstance(module, str)
        or not isinstance(qualname, str)
        or code is None
        or module == "__main__"
        or "<locals>" in qualname
        or function.__name__ == "<lambda>"
        or function.__dict__
        or function.__closure__
        or code.co_freevars
        or inspect.isgeneratorfunction(function)
        or inspect.iscoroutinefunction(function)
        or inspect.isasyncgenfunction(function)
    ):
        raise SconsExecutionTraceError("registered SCons FunctionAction identity is unstable")
    _no_controls(module, "FunctionAction module")
    _no_controls(qualname, "FunctionAction name")
    module_object = sys.modules.get(module)
    if module_object is None or function.__globals__ is not vars(module_object):
        raise SconsExecutionTraceError("FunctionAction globals do not match its imported module")
    source_value = inspect.getsourcefile(function)
    module_value = getattr(module_object, "__file__", None)
    if not isinstance(source_value, str) or not isinstance(module_value, str):
        raise SconsExecutionTraceError("FunctionAction module has no source file")
    source = Path(os.path.abspath(source_value))
    module_source = Path(os.path.abspath(module_value))
    if (
        source.suffix != ".py"
        or module_source.suffix != ".py"
        or source != module_source
        or Path(os.path.abspath(code.co_filename)) != source
    ):
        raise SconsExecutionTraceError("FunctionAction code and module source differ")
    source_value_bytes, source_status = _read_regular(
        source,
        label="FunctionAction module source",
        maximum=MAX_OUTPUT_BYTES,
        private=False,
        allowed_uids=frozenset({0, os.getuid()}),
    )
    closure_variables = inspect.getclosurevars(function)
    if closure_variables.nonlocals or closure_variables.unbound or closure_variables.globals:
        raise SconsExecutionTraceError("FunctionAction depends on mutable or external globals")
    allowed_builtins = frozenset({"bool", "bytes", "int", "len", "str"})
    if any(
        name not in allowed_builtins
        or closure_variables.builtins[name] is not getattr(builtins, name)
        for name in closure_variables.builtins
    ):
        raise SconsExecutionTraceError("FunctionAction depends on a non-pinned builtin")
    runtime = Path(sys.executable).resolve(strict=True)
    runtime_value, runtime_status = _read_regular(
        runtime,
        label="FunctionAction Python runtime",
        maximum=MAX_OUTPUT_BYTES,
        private=False,
        allowed_uids=frozenset({0, os.getuid()}),
    )
    code_value = marshal.dumps(code)
    semantic = {
        "builtins": sorted(closure_variables.builtins),
        "code": {
            "cellvars": list(code.co_cellvars),
            "firstLine": code.co_firstlineno,
            "freevars": list(code.co_freevars),
            "marshalSha256": hashlib.sha256(code_value).hexdigest(),
            "marshalSize": len(code_value),
            "name": code.co_name,
            "qualifiedName": code.co_qualname,
        },
        "moduleName": module,
        "moduleSha256": hashlib.sha256(source_value_bytes).hexdigest(),
        "moduleSize": len(source_value_bytes),
        "annotations": [
            [name, _immutable_value(value)]
            for name, value in sorted(function.__annotations__.items())
        ],
        "defaults": _immutable_value(function.__defaults__),
        "keywordDefaults": [
            [name, _immutable_value(value)]
            for name, value in sorted((function.__kwdefaults__ or {}).items())
        ],
        "qualifiedName": qualname,
        "schema": 1,
    }
    execution = {
        "moduleFile": {
            "path": str(source),
            "sha256": semantic["moduleSha256"],
            "size": len(source_value_bytes),
            "stat": _stat_record(source_status),
        },
        "pythonRuntime": {
            "bytecodeMagicHex": importlib.util.MAGIC_NUMBER.hex(),
            "cacheTag": sys.implementation.cache_tag,
            "implementation": sys.implementation.name,
            "marshalVersion": marshal.version,
            "path": str(runtime),
            "sha256": hashlib.sha256(runtime_value).hexdigest(),
            "size": len(runtime_value),
            "stat": _stat_record(runtime_status),
            "version": list(sys.version_info),
        },
    }
    semantic_bytes = canonical_json_line(semantic)
    instance = {"execution": execution, "semantic": semantic}
    return {
        **instance,
        "instanceSha256": hashlib.sha256(canonical_json_line(instance)).hexdigest(),
        "kind": "pythonFunction",
        "semanticSha256": hashlib.sha256(semantic_bytes).hexdigest(),
    }


def _registered_action(
    *,
    action_id: str,
    action_type: str,
    expected_display: str,
    action_material: bytes,
    function: object | None,
    tool_kind: str | None,
    prerequisite_paths: Iterable[Path] = (),
) -> RegisteredSconsAction:
    if not isinstance(action_id, str) or ACTION_ID.fullmatch(action_id) is None:
        raise SconsExecutionTraceError("registered SCons action ID is invalid")
    if action_type not in ("command", "function"):
        raise SconsExecutionTraceError("registered SCons action type is invalid")
    _text = expected_display
    if not isinstance(_text, str) or not _text:
        raise SconsExecutionTraceError("registered SCons action display is empty")
    _no_controls(_text, "registered SCons action display")
    if not isinstance(action_material, bytes) or not action_material:
        raise SconsExecutionTraceError("registered SCons action material is empty")
    if action_type == "command" and function is not None:
        raise SconsExecutionTraceError("registered command action has a callable")
    if action_type == "function" and function is None:
        raise SconsExecutionTraceError("registered FunctionAction lacks its callable")
    if action_type == "command" and tool_kind not in {
        "archive",
        "cmakeLinkerInput",
        "compiler",
        "esptool",
        "ldgen",
        "linker",
        "linkerPreprocessor",
        "partition",
        "ranlib",
    }:
        raise SconsExecutionTraceError("registered command action tool kind is invalid")
    if action_type == "function" and tool_kind is not None:
        raise SconsExecutionTraceError("registered FunctionAction has a tool kind")
    prerequisites = tuple(
        str(_absolute_operand(os.fspath(path), "registered SCons prerequisite"))
        for path in prerequisite_paths
    )
    if len(prerequisites) != len(set(prerequisites)):
        raise SconsExecutionTraceError("registered SCons prerequisites are duplicated")
    if action_type != "command" and prerequisites:
        raise SconsExecutionTraceError(
            "registered FunctionAction has command prerequisites"
        )
    callable_identity = _callable_identity(function) if function is not None else None
    return RegisteredSconsAction(
        action_id=action_id,
        action_type=action_type,
        action_sha256=hashlib.sha256(action_material).hexdigest(),
        display_sha256=hashlib.sha256(expected_display.encode("utf-8")).hexdigest(),
        tool_kind=tool_kind,
        prerequisite_paths=prerequisites,
        callable_identity_json=(
            canonical_json_line(callable_identity) if callable_identity is not None else None
        ),
    )


def registered_command_action(
    action_id: str,
    *,
    expected_display: str,
    action_material: bytes,
    tool_kind: str,
    prerequisite_paths: Iterable[Path] = (),
) -> RegisteredSconsAction:
    return _registered_action(
        action_id=action_id,
        action_type="command",
        expected_display=expected_display,
        action_material=action_material,
        function=None,
        tool_kind=tool_kind,
        prerequisite_paths=prerequisite_paths,
    )


def registered_function_action(
    action_id: str,
    *,
    expected_display: str,
    action_material: bytes,
    function: object,
) -> RegisteredSconsAction:
    del action_id, expected_display, action_material, function
    raise SconsExecutionTraceError(
        "generic SCons FunctionAction registration is forbidden; suppress or replace it"
    )


def _single_output(arguments: list[str]) -> Path:
    positions = [index for index, value in enumerate(arguments) if value == "-o"]
    if len(positions) != 1 or positions[0] + 1 >= len(arguments):
        raise SconsExecutionTraceError("SCons tool lacks one exact -o output")
    if any(value.startswith("-o") and value != "-o" for value in arguments[1:]):
        raise SconsExecutionTraceError("SCons tool uses an attached -o output")
    return Path(os.path.abspath(arguments[positions[0] + 1]))


def _dependency_switches(arguments: list[str]) -> None:
    if arguments.count("-MD") != 1:
        raise SconsExecutionTraceError("SCons compiler must use exactly one plain -MD")
    for index, argument in enumerate(arguments[1:], start=1):
        if argument.startswith("-M") and argument != "-MD":
            raise SconsExecutionTraceError("SCons compiler uses an attached dependency switch")
        if argument.startswith(("-Wp,", "-Wa,")) and any(
            item.startswith(("-M", "--M"))
            for item in argument.split(",")[1:]
        ):
            raise SconsExecutionTraceError("SCons compiler forwards a dependency switch")
        if argument in ("-Xassembler", "-Xpreprocessor"):
            if index + 1 >= len(arguments) or arguments[index + 1].startswith(
                ("-M", "--M")
            ):
                raise SconsExecutionTraceError(
                    "SCons compiler forwards a dependency switch"
                )
        if argument.startswith(("-Xassembler=", "-Xpreprocessor=")) and argument.split(
            "=", 1
        )[1].startswith(("-M", "--M")):
            raise SconsExecutionTraceError("SCons compiler forwards a dependency switch")


def _forbid_compiler_driver_overrides(arguments: list[str]) -> None:
    separate_options = frozenset(
        {
            "-B",
            "--specs",
            "-specs",
            "-wrapper",
            "--sysroot",
            "-isysroot",
            "-iplugindir",
            "-fplugin",
            "-Xassembler",
            "-Xlinker",
            "-Xpreprocessor",
        }
    )
    attached_prefixes = (
        "-B",
        "--specs=",
        "-specs=",
        "-wrapper=",
        "-fuse-ld=",
        "--sysroot=",
        "-isysroot=",
        "-iplugindir=",
        "-fplugin=",
        "-fplugin-arg-",
        "-Xassembler=",
        "-Xlinker=",
        "-Xpreprocessor=",
    )
    for argument in arguments[1:]:
        if argument in separate_options or any(
            argument.startswith(prefix) for prefix in attached_prefixes
        ):
            raise SconsExecutionTraceError(
                "SCons compiler driver overrides an executable or tool search authority"
            )
        if argument.startswith("-Wl,") and any(
            item in ("-plugin", "--plugin")
            or item.startswith(
                ("-plugin=", "--plugin=", "-plugin-opt=", "--plugin-opt=")
            )
            for item in argument.split(",")[1:]
        ):
            raise SconsExecutionTraceError(
                "SCons compiler driver forwards an unauthorized linker plugin"
            )


def _forbid_unreceipted_driver_side_outputs(arguments: list[str]) -> None:
    exact_options = frozenset(
        {
            "--coverage",
            "-coverage",
            "-fbranch-probabilities",
            "-fcallgraph-info",
            "-fprofile-arcs",
            "-fprofile-generate",
            "-fprofile-use",
            "-fstack-usage",
            "-ftest-coverage",
            "-ftime-trace",
            "-gsplit-dwarf",
            "-save-temps",
            "-save-temps=cwd",
            "-save-temps=obj",
        }
    )
    separate_options = frozenset(
        {
            "-aux-info",
            "-dumpbase",
            "-dumpbase-ext",
            "-dumpdir",
            "-fopt-info",
        }
    )
    attached_prefixes = (
        "-fdump-",
        "-fcallgraph-info=",
        "-fopt-info",
        "-fprofile",
        "-fauto-profile",
        "-ftime-trace",
        "-save-temps=",
        "-aux-info=",
    )
    forwarded_linker_prefixes = (
        "--dependency-file=",
        "--out-implib=",
        "--output-def=",
        "--thinlto-cache-dir=",
        "--thinlto-index-only=",
    )
    for argument in arguments[1:]:
        if (
            argument in exact_options
            or argument in separate_options
            or any(argument.startswith(prefix) for prefix in attached_prefixes)
        ):
            raise SconsExecutionTraceError(
                "SCons compiler driver requests an unreceipted side output"
            )
        if argument.startswith("-Wl,") and any(
            item in ("--dependency-file", "--out-implib", "--output-def")
            or item.startswith(forwarded_linker_prefixes)
            for item in argument.split(",")[1:]
        ):
            raise SconsExecutionTraceError(
                "SCons compiler driver forwards an unreceipted linker side output"
            )


def _map_output(arguments: list[str]) -> Path:
    values: list[str] = []
    for index, argument in enumerate(arguments):
        if argument.startswith(("-Wl,-Map=", "-Wl,--Map=")):
            values.append(argument.split("=", 1)[1])
        elif argument.startswith(("-Wl,-Map,", "-Wl,--Map,")):
            values.append(argument.split(",", 2)[2])
        elif argument in ("-Wl,-Map", "-Wl,--Map") and index + 1 < len(arguments):
            values.append(arguments[index + 1])
    if not values or any(not value for value in values):
        raise SconsExecutionTraceError("SCons linker lacks one exact map output")
    normalized = {Path(os.path.abspath(value)) for value in values}
    if len(normalized) != 1:
        raise SconsExecutionTraceError("SCons linker names divergent map outputs")
    return next(iter(normalized))


def _linker_map_load_closure(
    value: bytes,
    *,
    authorized_input_roots: Iterable[Path],
    direct_inputs: Iterable[Path],
    library_requests: Iterable[tuple[str, Path | None]],
) -> tuple[list[dict[str, object]], list[Path], list[dict[str, object]]]:
    if not value or not value.endswith(b"\n") or b"\x00" in value or b"\r" in value:
        raise SconsExecutionTraceError("SCons linker map framing is invalid")
    try:
        text = value.decode("utf-8", "strict")
    except UnicodeError as error:
        raise SconsExecutionTraceError("SCons linker map is not UTF-8") from error
    load_records: list[dict[str, object]] = []
    load_paths: list[Path] = []
    for line in text.splitlines():
        if not line.startswith("LOAD "):
            continue
        spelling = line[5:]
        if (
            not spelling
            or not os.path.isabs(spelling)
            or spelling != spelling.strip()
            or any(character.isspace() for character in spelling)
        ):
            raise SconsExecutionTraceError(
                "SCons linker map LOAD row is not one absolute path"
            )
        path = _beneath(
            Path(os.path.abspath(spelling)),
            authorized_input_roots,
            "SCons linker map LOAD input",
        )
        if path.suffix not in (".o", ".a"):
            raise SconsExecutionTraceError(
                "SCons linker map LOAD row is not a static object or archive"
            )
        load_records.append(
            {
                "ordinal": len(load_records),
                "path": str(path),
                "spelling": spelling,
            }
        )
        load_paths.append(path)
    if not load_paths:
        raise SconsExecutionTraceError("SCons linker map has no LOAD closure")
    load_set = set(load_paths)
    explicit_inputs = {
        path for path in direct_inputs if path.suffix in (".o", ".a")
    }
    missing = sorted(explicit_inputs - load_set, key=lambda item: os.fsencode(str(item)))
    if missing:
        raise SconsExecutionTraceError(
            "SCons linker map omits an explicit object or archive"
        )
    bindings: list[dict[str, object]] = []
    for request_ordinal, (archive_name, explicit_path) in enumerate(library_requests):
        matching_paths = {
            path for path in load_paths if path.name == archive_name
        }
        if explicit_path is not None:
            matching_paths &= {explicit_path}
        if len(matching_paths) != 1:
            raise SconsExecutionTraceError(
                "SCons linker map does not uniquely bind a static library request"
            )
        selected = next(iter(matching_paths))
        shared_candidates = [
            candidate
            for candidate in (
                selected.with_suffix(".dylib"),
                selected.with_suffix(".so"),
                *selected.parent.glob(selected.stem + ".so.*"),
            )
            if candidate.exists()
        ]
        if shared_candidates:
            raise SconsExecutionTraceError(
                "SCons linker map static library has a competing shared candidate"
            )
        load_ordinals = [
            index for index, path in enumerate(load_paths) if path == selected
        ]
        bindings.append(
            {
                "archiveName": archive_name,
                "loadOrdinals": load_ordinals,
                "path": str(selected),
                "requestOrdinal": request_ordinal,
                "resolution": (
                    "explicit-search-directory"
                    if explicit_path is not None
                    else "linker-implicit-static-search"
                ),
            }
        )
    unique_paths: list[Path] = []
    seen: set[Path] = set()
    for path in load_paths:
        if path not in seen:
            seen.add(path)
            unique_paths.append(path)
    return load_records, unique_paths, bindings


def _absolute_operand(value: str, label: str) -> Path:
    if (
        not value
        or not os.path.isabs(value)
        or os.path.normpath(value) != value
        or any(character in value for character in "\x00\r\n")
    ):
        raise SconsExecutionTraceError(f"{label} is not one canonical absolute path")
    return Path(value)


def _partition_source_operand(value: str, action_cwd: Path, label: str) -> Path:
    """Resolve the one pinned partition CSV operand without accepting aliases.

    The pinned PlatformIO adapter renders the project-level partition CSV as a
    basename even though the SCons source node is absolute.  That basename is
    interpreted by the child process relative to the already sealed action
    cwd.  Keep accepting canonical absolute operands for the synthetic harness,
    but allow only a single basename for the adapter form: no ``./``, parent
    traversal, nested spelling, or platform-dependent normalization aliases.
    """

    if os.path.isabs(value):
        return _absolute_operand(value, label)
    if (
        not value
        or Path(value).name != value
        or value in (".", "..")
        or os.path.normpath(value) != value
        or any(character in value for character in "\x00\r\n")
    ):
        raise SconsExecutionTraceError(
            f"{label} is not one canonical absolute path or pinned project basename"
        )
    if (
        not action_cwd.is_absolute()
        or Path(os.path.normpath(str(action_cwd))) != action_cwd
    ):
        raise SconsExecutionTraceError("SCons action cwd is not canonical")
    return action_cwd / value


def _compiler_source_operand_matches(
    value: str,
    source: Path,
    action_cwd: Path,
) -> bool:
    """Match the compiler source without consulting the ambient process cwd.

    The pinned SCons adapter may render a project source either as its exact
    canonical absolute path or as the one canonical spelling relative to the
    sealed action cwd.  Comparing against only those two spellings prevents a
    later consumer running from another cwd from changing command semantics,
    while also refusing ``./``, parent traversal, and other path aliases.
    """

    if (
        not action_cwd.is_absolute()
        or Path(os.path.normpath(str(action_cwd))) != action_cwd
    ):
        raise SconsExecutionTraceError("SCons action cwd is not canonical")
    if value == str(source):
        return True
    try:
        relative = source.relative_to(action_cwd)
    except ValueError:
        return False
    relative_text = str(relative)
    return relative_text not in ("", ".") and value == relative_text


def _defined_path(argument: str, prefix: str, label: str) -> Path:
    if not argument.startswith(prefix) or len(argument) == len(prefix):
        raise SconsExecutionTraceError(f"{label} definition is missing")
    return _absolute_operand(argument[len(prefix) :], label)


def _exact_expected_sources(
    expected_sources: Iterable[Path],
    *,
    label: str,
) -> tuple[Path, ...]:
    sources = tuple(expected_sources)
    if not sources or len(sources) != len(set(sources)):
        raise SconsExecutionTraceError(f"{label} planned sources are empty or duplicated")
    if any(
        not source.is_absolute()
        or Path(os.path.normpath(str(source))) != source
        for source in sources
    ):
        raise SconsExecutionTraceError(f"{label} planned source is not canonical")
    return sources


def _command_contract(
    tool_kind: str,
    tool: Path,
    arguments: list[str],
    authorized_input_roots: Iterable[Path],
    expected_sources: Iterable[Path],
    expected_prerequisites: Iterable[Path],
    *,
    action_cwd: Path,
) -> _CommandContract:
    outputs: list[tuple[Path, str]] = []
    inputs: list[Path] = []
    composite_executables: list[Path] = []
    link_libraries: list[tuple[str, Path | None]] = []
    prerequisites = tuple(expected_prerequisites)
    if tool_kind not in ("ldgen", "partition") and prerequisites:
        raise SconsExecutionTraceError(
            "SCons command action has unexpected explicit prerequisites"
        )
    if tool_kind == "compiler":
        if arguments.count("-c") != 1:
            raise SconsExecutionTraceError("SCons compiler action lacks one -c source")
        sources = tuple(expected_sources)
        if len(sources) != 1:
            raise SconsExecutionTraceError("SCons compiler action lacks one planned source")
        source = _exact_expected_sources(
            sources, label="SCons compiler"
        )[0]
        source_positions = [
            index
            for index, argument in enumerate(arguments[1:], start=1)
            if _compiler_source_operand_matches(argument, source, action_cwd)
        ]
        if len(source_positions) != 1 or source_positions[0] <= arguments.index("-c"):
            raise SconsExecutionTraceError(
                "SCons compiler argv does not contain its one planned source"
            )
        output = _single_output(arguments)
        if output.suffix != ".o":
            raise SconsExecutionTraceError("SCons compiler output is not an object")
        _dependency_switches(arguments)
        _forbid_compiler_driver_overrides(arguments)
        _forbid_unreceipted_driver_side_outputs(arguments)
        outputs = [(output, "object"), (output.with_suffix(".d"), "dependency")]
        inputs = [source]
    elif tool_kind == "linker":
        if "-c" in arguments:
            raise SconsExecutionTraceError("SCons linker action contains -c")
        _forbid_compiler_driver_overrides(arguments)
        _forbid_unreceipted_driver_side_outputs(arguments)
        dynamic_link_options = frozenset(
            {"-Bdynamic", "-dy", "-call_shared", "--dynamic-linker"}
        )
        if any(
            value in dynamic_link_options
            or (
                value.startswith("-Wl,")
                and any(
                    item in dynamic_link_options
                    for item in value.split(",")[1:]
                )
            )
            for value in arguments
        ):
            raise SconsExecutionTraceError(
                "SCons production linker forbids dynamic-library mode"
            )
        output = _single_output(arguments)
        if output.suffix != ".elf":
            raise SconsExecutionTraceError("SCons linker output is not an ELF")
        outputs = [(output, "elf"), (_map_output(arguments), "linkerMap")]
        inputs = [
            Path(os.path.abspath(value))
            for value in arguments[1:]
            if not value.startswith("-") and Path(value).suffix in (".o", ".a")
        ]
        if any(
            not value.startswith("-")
            and (
                Path(value).suffix in (".dylib", ".so")
                or ".so." in Path(value).name
            )
            for value in arguments[1:]
        ):
            raise SconsExecutionTraceError("SCons production linker forbids shared inputs")
        library_directories: list[Path] = []
        libraries: list[str] = []
        linker_scripts: list[str] = []
        index = 1
        while index < len(arguments):
            argument = arguments[index]
            if argument.startswith("-Wl,") and any(
                item.startswith("-l") for item in argument.split(",")[1:]
            ):
                raise SconsExecutionTraceError(
                    "SCons linker hides a library inside -Wl forwarding"
                )
            if argument == "-L":
                index += 1
                if index >= len(arguments):
                    raise SconsExecutionTraceError("SCons linker has a dangling -L")
                directory_text = arguments[index]
            elif argument.startswith("-L") and len(argument) > 2:
                directory_text = argument[2:]
            else:
                directory_text = ""
            if directory_text:
                directory = _beneath(
                    Path(os.path.abspath(directory_text)),
                    authorized_input_roots,
                    "SCons linker library directory",
                )
                if not directory.is_dir() or directory in library_directories:
                    raise SconsExecutionTraceError(
                        "SCons linker library directory is missing or duplicated"
                    )
                library_directories.append(directory)
            if argument == "-l":
                index += 1
                if index >= len(arguments):
                    raise SconsExecutionTraceError("SCons linker has a dangling -l")
                libraries.append(arguments[index])
            elif argument.startswith("-l") and len(argument) > 2:
                libraries.append(argument[2:])
            if argument == "-T":
                index += 1
                if index >= len(arguments):
                    raise SconsExecutionTraceError("SCons linker has a dangling -T")
                linker_scripts.append(arguments[index])
            elif argument.startswith("-T") and len(argument) > 2:
                linker_scripts.append(argument[2:])
            index += 1
        for library in libraries:
            if not library or any(character in library for character in "/\\\x00\r\n"):
                raise SconsExecutionTraceError("SCons linker library name is invalid")
            if library.startswith(":") and not library.endswith(".a"):
                raise SconsExecutionTraceError(
                    "SCons production linker permits only exact static -l: archives"
                )
            exact_archive = library.startswith(":")
            names = [library[1:]] if library.startswith(":") else [f"lib{library}.a"]
            matches = [
                directory / name
                for directory in library_directories
                for name in names
                if (directory / name).is_file()
            ]
            if len(matches) > 1 or (exact_archive and len(matches) != 1):
                raise SconsExecutionTraceError(
                    "SCons linker library cannot be resolved exactly"
                )
            if not exact_archive:
                shared_candidates = [
                    candidate
                    for directory in library_directories
                    for candidate in (
                        directory / f"lib{library}.dylib",
                        directory / f"lib{library}.so",
                        *directory.glob(f"lib{library}.so.*"),
                    )
                    if candidate.exists()
                ]
                if shared_candidates:
                    raise SconsExecutionTraceError(
                        "SCons linker library has a competing shared candidate"
                    )
            selected = matches[0] if matches else None
            if selected is not None:
                inputs.append(selected)
            link_libraries.append((names[0], selected))
        for script in linker_scripts:
            if not script or any(character in script for character in "\x00\r\n"):
                raise SconsExecutionTraceError("SCons linker script name is invalid")
            provided = Path(script)
            if provided.is_absolute():
                selected = _beneath(
                    provided,
                    authorized_input_roots,
                    "SCons linker script",
                )
                if not selected.is_file():
                    raise SconsExecutionTraceError("SCons linker script is missing")
            else:
                matches = [
                    directory / provided
                    for directory in library_directories
                    if (directory / provided).is_file()
                ]
                if not matches:
                    raise SconsExecutionTraceError(
                        "SCons relative linker script cannot be resolved through -L"
                    )
                selected = matches[0]
            inputs.append(selected)
    elif tool_kind == "cmakeLinkerInput":
        if len(arguments) != 8 or arguments[6] != "-P":
            raise SconsExecutionTraceError(
                "SCons CMake linker-input command grammar is invalid"
            )
        nested_compiler = _defined_path(
            arguments[1], "-DCC=", "SCons CMake nested compiler"
        )
        source = _defined_path(
            arguments[2], "-DSOURCE=", "SCons CMake linker-input source"
        )
        output = _defined_path(
            arguments[3], "-DTARGET=", "SCons CMake linker-input target"
        )
        config_directory = _defined_path(
            arguments[4], "-DCONFIG_DIR=", "SCons CMake config directory"
        )
        linker_directory = _defined_path(
            arguments[5], "-DLD_DIR=", "SCons CMake linker directory"
        )
        generator = _absolute_operand(
            arguments[7], "SCons CMake linker-input generator"
        )
        sources = _exact_expected_sources(
            expected_sources, label="SCons CMake linker-input"
        )
        if (
            sources != (source,)
            or source.name not in ("memory.ld.in", "sections.ld.in")
            or output.name != source.name
            or config_directory.name != "config"
            or linker_directory.name != "ld"
            or generator.name != "linker_script_generator.cmake"
        ):
            raise SconsExecutionTraceError(
                "SCons CMake linker-input operands differ from the pinned graph"
            )
        outputs = [(output, "linkerInput")]
        inputs = [
            source,
            config_directory,
            linker_directory,
            generator,
        ]
        composite_executables = [nested_compiler]
    elif tool_kind == "linkerPreprocessor":
        if (
            len(arguments) != 11
            or not arguments[1].startswith("-I")
            or len(arguments[1]) == 2
            or not arguments[2].startswith("-I")
            or len(arguments[2]) == 2
            or arguments[3:8] != ["-C", "-P", "-x", "c", "-E"]
            or arguments[9] != "-o"
        ):
            raise SconsExecutionTraceError(
                "SCons linker preprocessor command grammar is invalid"
            )
        config_directory = _absolute_operand(
            arguments[1][2:], "SCons linker preprocessor config directory"
        )
        linker_directory = _absolute_operand(
            arguments[2][2:], "SCons linker preprocessor linker directory"
        )
        source = _absolute_operand(
            arguments[8], "SCons linker preprocessor source"
        )
        output = _absolute_operand(
            arguments[10], "SCons linker preprocessor target"
        )
        sources = _exact_expected_sources(
            expected_sources, label="SCons linker preprocessor"
        )
        if (
            sources != (source,)
            or source.name != "memory.ld.in"
            or output.name != "memory.ld"
            or config_directory.name != "config"
            or linker_directory.name != "ld"
        ):
            raise SconsExecutionTraceError(
                "SCons linker preprocessor operands differ from the pinned graph"
            )
        outputs = [(output, "linkerScript")]
        inputs = [source, config_directory, linker_directory]
    elif tool_kind == "ldgen":
        if (
            len(arguments) < 18
            or arguments[2] != "--input"
            or arguments[4] != "--config"
            or arguments[6] != "--fragments"
            or arguments.count("--output") != 1
        ):
            raise SconsExecutionTraceError("SCons ldgen command grammar is invalid")
        output_index = arguments.index("--output", 7)
        if output_index <= 7 or arguments[output_index:] != [
            "--output",
            arguments[output_index + 1] if output_index + 1 < len(arguments) else "",
            "--kconfig",
            arguments[output_index + 3] if output_index + 3 < len(arguments) else "",
            "--env-file",
            arguments[output_index + 5] if output_index + 5 < len(arguments) else "",
            "--libraries-file",
            arguments[output_index + 7] if output_index + 7 < len(arguments) else "",
            "--objdump",
            arguments[output_index + 9] if output_index + 9 < len(arguments) else "",
        ]:
            raise SconsExecutionTraceError("SCons ldgen option order is invalid")
        launcher = _absolute_operand(arguments[1], "SCons ldgen launcher")
        source = _absolute_operand(arguments[3], "SCons ldgen source")
        configuration = _absolute_operand(arguments[5], "SCons ldgen configuration")
        fragments = [
            _absolute_operand(value, "SCons ldgen fragment")
            for value in arguments[7:output_index]
        ]
        output = _absolute_operand(arguments[output_index + 1], "SCons ldgen output")
        kconfig = _absolute_operand(arguments[output_index + 3], "SCons ldgen Kconfig")
        environment_file = _absolute_operand(
            arguments[output_index + 5], "SCons ldgen environment file"
        )
        libraries_file = _absolute_operand(
            arguments[output_index + 7], "SCons ldgen libraries file"
        )
        objdump = _absolute_operand(
            arguments[output_index + 9], "SCons ldgen objdump"
        )
        sources = _exact_expected_sources(expected_sources, label="SCons ldgen")
        archive_sources = _exact_expected_sources(
            prerequisites, label="SCons ldgen archive prerequisite"
        )
        if (
            sources != (source,)
            or any(item.suffix != ".a" for item in archive_sources)
            or launcher.name != "ldgen.py"
            or source.name != "sections.ld.in"
            or output.name != "sections.ld"
            or not fragments
            or len(fragments) != len(set(fragments))
            or any(fragment.suffix != ".lf" for fragment in fragments)
            or kconfig.name != "Kconfig"
            or environment_file.name != "config.env"
            or libraries_file.name != "ldgen_libraries_pio"
            or "objdump" not in objdump.name
        ):
            raise SconsExecutionTraceError(
                "SCons ldgen operands differ from the pinned graph"
            )
        outputs = [(output, "linkerScript")]
        inputs = [
            launcher,
            source,
            configuration,
            *fragments,
            kconfig,
            environment_file,
            libraries_file,
            *archive_sources,
        ]
        composite_executables = [objdump]
    elif tool_kind == "archive":
        if len(arguments) < 4 or arguments[1] != "rcD":
            raise SconsExecutionTraceError(
                "SCons archive command must use exact deterministic rcD grammar"
            )
        output = _absolute_operand(arguments[2], "SCons archive output")
        members = tuple(
            _absolute_operand(value, "SCons archive member")
            for value in arguments[3:]
        )
        sources = _exact_expected_sources(expected_sources, label="SCons archive")
        if members != sources or any(member.suffix != ".o" for member in members):
            raise SconsExecutionTraceError(
                "SCons archive member order differs from the pinned graph"
            )
        if output.suffix != ".a":
            raise SconsExecutionTraceError("SCons archive output is not .a")
        outputs = [(output, "archive")]
        inputs = list(members)
    elif tool_kind == "ranlib":
        if len(arguments) != 3 or arguments[1] != "-D":
            raise SconsExecutionTraceError(
                "SCons ranlib command must use exact deterministic -D grammar"
            )
        output = _absolute_operand(arguments[2], "SCons ranlib output")
        if output.suffix != ".a":
            raise SconsExecutionTraceError("SCons ranlib output is not .a")
        outputs = [(output, "archiveIndex")]
        inputs = [output]
    elif tool_kind == "esptool":
        if (
            tool.name not in ("esptool", "esptool.py")
            or arguments[0] != str(tool)
            or arguments.count("elf2image") != 1
            or arguments.index("elf2image") != 3
            or arguments[1] != "--chip"
            or not arguments[2]
            or arguments[2].startswith("-")
        ):
            raise SconsExecutionTraceError(
                "SCons esptool action lacks its exact direct elf2image launcher"
            )
        output_position = [
            index for index, value in enumerate(arguments) if value == "-o"
        ]
        if (
            output_position != [len(arguments) - 3]
            or len(arguments) < 8
            or not arguments[-1].endswith(".elf")
            or arguments[-1].startswith("-")
        ):
            raise SconsExecutionTraceError(
                "SCons esptool elf2image input/output grammar is invalid"
            )
        permitted_options = frozenset(
            {
                "--elf-sha256-offset",
                "--flash-freq",
                "--flash-mmu-page-size",
                "--flash-mode",
                "--flash-size",
                "--max-rev-full",
                "--min-rev",
                "--min-rev-full",
            }
        )
        option_index = 4
        seen_options: set[str] = set()
        while option_index < output_position[0]:
            option = arguments[option_index]
            if (
                option not in permitted_options
                or option in seen_options
                or option_index + 1 >= output_position[0]
                or not arguments[option_index + 1]
                or arguments[option_index + 1].startswith("-")
            ):
                raise SconsExecutionTraceError(
                    "SCons esptool elf2image option grammar is invalid"
                )
            seen_options.add(option)
            option_index += 2
        output = _single_output(arguments)
        inputs = [Path(os.path.abspath(arguments[-1]))]
        if output.name == "firmware.bin" and inputs[0].name == "firmware.elf":
            expected_options = [
                "--flash-mode",
                "dio",
                "--flash-freq",
                "40m",
                "--flash-size",
                "16MB",
                "--min-rev-full",
                "300",
                "--max-rev-full",
                "399",
                "--elf-sha256-offset",
                "0xb0",
            ]
        elif output.name == "bootloader.bin" and inputs[0].name == "bootloader.elf":
            expected_options = [
                "--flash-mode",
                "dio",
                "--flash-freq",
                "40m",
                "--flash-size",
                "16MB",
                "--min-rev-full",
                "300",
                "--max-rev-full",
                "399",
            ]
        else:
            raise SconsExecutionTraceError(
                "SCons esptool input/output is outside the production image census"
            )
        if arguments[4 : output_position[0]] != expected_options:
            raise SconsExecutionTraceError(
                "SCons esptool revision-bounded argv differs from production authority"
            )
        outputs = [(output, "firmwareImage")]
    elif tool_kind == "partition":
        if (
            len(arguments) != 9
            or arguments[0] != str(tool)
            or arguments[2:7]
            != ["-q", "--offset", "65536", "--flash-size", "16MB"]
        ):
            raise SconsExecutionTraceError(
                "SCons partition action differs from its exact pinned argv grammar"
            )
        launcher = _beneath(
            _absolute_operand(arguments[1], "SCons partition generator"),
            authorized_input_roots,
            "SCons partition generator",
        )
        source = _partition_source_operand(
            arguments[7], action_cwd, "SCons partition source"
        )
        output = _absolute_operand(arguments[8], "SCons partition output")
        sources = _exact_expected_sources(expected_sources, label="SCons partition")
        launchers = _exact_expected_sources(
            prerequisites, label="SCons partition generator prerequisite"
        )
        if (
            sources != (source,)
            or launchers != (launcher,)
            or launcher.name != "gen_esp32part.py"
            or source.suffix != ".csv"
            or output.name != "partitions.bin"
        ):
            raise SconsExecutionTraceError(
                "SCons partition operands differ from the pinned graph"
            )
        inputs = [launcher, source]
        outputs = [(output, "partitionImage")]
    else:
        raise SconsExecutionTraceError("SCons command action has an unsupported tool kind")
    if len({path for path, _ in outputs}) != len(outputs):
        raise SconsExecutionTraceError("SCons command action aliases two output roles")
    if not outputs:
        raise SconsExecutionTraceError("SCons command action has no authoritative output")
    return _CommandContract(
        outputs=tuple(outputs),
        inputs=tuple(inputs),
        composite_executables=tuple(composite_executables),
        link_libraries=tuple(link_libraries),
    )


def _input_receipt(
    path: Path,
    label: str,
    *,
    immutable_roots: Iterable[Path] = (),
) -> dict[str, object]:
    immutable = any(
        path == root or path.is_relative_to(root) for root in immutable_roots
    )
    allowed_uids = (
        frozenset({0, os.getuid()}) if immutable else frozenset({os.getuid()})
    )
    try:
        lexical = path.lstat()
    except OSError as error:
        raise SconsExecutionTraceError(f"{label} cannot be inspected: {error}") from error
    if stat.S_ISDIR(lexical.st_mode):
        if lexical.st_uid not in allowed_uids or stat.S_IMODE(lexical.st_mode) & 0o022:
            raise SconsExecutionTraceError(f"{label} directory is not mode-protected")
        entries: list[dict[str, object]] = []
        pending = [path]
        while pending:
            directory = pending.pop()
            try:
                with os.scandir(directory) as scanner:
                    children = sorted(scanner, key=lambda item: os.fsencode(item.name))
            except OSError as error:
                raise SconsExecutionTraceError(
                    f"{label} directory cannot be enumerated: {error}"
                ) from error
            for child in children:
                _no_controls(child.name, f"{label} directory entry")
                child_path = Path(child.path)
                child_status = child.stat(follow_symlinks=False)
                relative = child_path.relative_to(path).as_posix()
                mode = stat.S_IMODE(child_status.st_mode)
                if child_status.st_uid not in allowed_uids or mode & 0o022:
                    raise SconsExecutionTraceError(
                        f"{label} directory contains an untrusted writable entry"
                    )
                if stat.S_ISDIR(child_status.st_mode):
                    entries.append(
                        {
                            "kind": "directory",
                            "mode": mode,
                            "path": relative,
                            "uid": child_status.st_uid,
                        }
                    )
                    pending.append(child_path)
                elif stat.S_ISREG(child_status.st_mode) and child_status.st_nlink == 1:
                    child_value, opened = _read_regular(
                        child_path,
                        label=f"{label} directory file",
                        maximum=MAX_OUTPUT_BYTES,
                        private=False,
                        allowed_uids=allowed_uids,
                    )
                    entries.append(
                        {
                            "kind": "file",
                            "mode": stat.S_IMODE(opened.st_mode),
                            "mtimeNs": opened.st_mtime_ns,
                            "path": relative,
                            "sha256": hashlib.sha256(child_value).hexdigest(),
                            "size": len(child_value),
                            "uid": opened.st_uid,
                        }
                    )
                else:
                    raise SconsExecutionTraceError(
                        f"{label} directory contains a symlink, hard link, or special file"
                    )
                if len(entries) > MAX_DIRECTORY_INPUT_ENTRIES:
                    raise SconsExecutionTraceError(
                        f"{label} directory exceeds its entry bound"
                    )
        entries.sort(key=lambda item: os.fsencode(str(item["path"])))
        manifest = canonical_json_line(entries)
        if len(manifest) > MAX_RESPONSE_BYTES:
            raise SconsExecutionTraceError(
                f"{label} directory manifest exceeds its byte bound"
            )
        try:
            after = path.lstat()
        except OSError as error:
            raise SconsExecutionTraceError(
                f"{label} directory cannot be rechecked: {error}"
            ) from error
        stable = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
        )
        if any(getattr(lexical, field) != getattr(after, field) for field in stable):
            raise SconsExecutionTraceError(
                f"{label} directory changed while being enumerated"
            )
        return {
            "entryCount": len(entries),
            "kind": "directoryTree",
            "localTrustClass": (
                "mode-protected-input-local-nonsignable"
                if immutable
                else "builder-writable-input-local-nonsignable"
            ),
            "manifestSha256": hashlib.sha256(manifest).hexdigest(),
            "mode": stat.S_IMODE(lexical.st_mode),
            "mtimeNs": lexical.st_mtime_ns,
            "path": str(path),
            "productionSignable": False,
            "uid": lexical.st_uid,
        }
    if not stat.S_ISREG(lexical.st_mode):
        raise SconsExecutionTraceError(f"{label} is neither a file nor directory")
    value, status = _read_regular(
        path,
        label=label,
        maximum=MAX_OUTPUT_BYTES,
        private=False,
        allowed_uids=allowed_uids,
    )
    return {
        "device": status.st_dev,
        "inode": status.st_ino,
        "kind": "regularFile",
        "localTrustClass": (
            "mode-protected-input-local-nonsignable"
            if immutable
            else "builder-writable-input-local-nonsignable"
        ),
        "mode": stat.S_IMODE(status.st_mode),
        "mtimeNs": status.st_mtime_ns,
        "path": str(path),
        "productionSignable": False,
        "sha256": hashlib.sha256(value).hexdigest(),
        "size": len(value),
    }


def _parse_dependency_file(
    value: bytes,
    *,
    cwd: Path,
    expected_target: Path,
    expected_source: Path,
) -> list[Path]:
    if not value or len(value) > MAX_RESPONSE_BYTES or not value.endswith(b"\n"):
        raise SconsExecutionTraceError("compiler dependency file is empty or truncated")
    if b"\r" in value or b"\x00" in value:
        raise SconsExecutionTraceError("compiler dependency file has invalid framing")
    logical = value.replace(b"\\\n", b" ")
    if b"\\" in logical:
        raise SconsExecutionTraceError("compiler dependency file uses unsupported escaping")
    try:
        text = logical.decode("utf-8", "strict").strip()
    except UnicodeError as error:
        raise SconsExecutionTraceError("compiler dependency file is not UTF-8") from error
    if text.count(":") != 1:
        raise SconsExecutionTraceError("compiler dependency file does not contain one rule")
    target_text, dependency_text = text.split(":", 1)
    target = Path(target_text.strip())
    if not target.is_absolute():
        target = cwd / target
    if Path(os.path.normpath(target)) != expected_target:
        raise SconsExecutionTraceError("compiler dependency target differs from object")
    dependencies: list[Path] = []
    seen: set[Path] = set()
    for token in dependency_text.split():
        lexical = Path(token)
        if not lexical.is_absolute():
            lexical = cwd / lexical
        dependency = Path(os.path.abspath(lexical))
        try:
            resolved = lexical.resolve(strict=True)
        except OSError as error:
            raise SconsExecutionTraceError(
                f"compiler dependency cannot be resolved: {error}"
            ) from error
        if resolved != dependency:
            raise SconsExecutionTraceError(
                "compiler dependency traverses a symbolic-link or alias"
            )
        if dependency in seen:
            continue
        seen.add(dependency)
        dependencies.append(dependency)
    if not dependencies:
        raise SconsExecutionTraceError("compiler dependency set is empty")
    if expected_source not in dependencies:
        raise SconsExecutionTraceError("compiler dependency set lacks its primary source")
    return dependencies


class SconsExecutionTraceWriter:
    def __init__(
        self,
        evidence_directory: Path,
        *,
        build_root: Path,
        project_directory: Path,
        temporary_directory: Path,
        authorized_input_roots: Iterable[Path],
        invocation_nonce: str,
        image_role: int,
        release_spec_sha256: str,
        build_context_sha256: str,
        source_manifest_sha256: str,
        toolchain_manifest_sha256: str,
        build_environment_sha256: str,
        authorized_delegate: object,
        authorized_escape: object,
        authorized_shells: dict[str, str],
        authorized_tools: dict[str, str],
        authorized_child_environment: dict[str, str],
        authorized_executable_roots: Iterable[Path],
        immutable_input_roots: Iterable[Path] = (),
    ) -> None:
        directory = _strict_private_directory(evidence_directory, "SCons evidence directory")
        self.binding = _build_binding(
            invocation_nonce=invocation_nonce,
            image_role=image_role,
            release_spec_sha256=release_spec_sha256,
            build_context_sha256=build_context_sha256,
            source_manifest_sha256=source_manifest_sha256,
            toolchain_manifest_sha256=toolchain_manifest_sha256,
            build_environment_sha256=build_environment_sha256,
        )
        self.directory = directory
        self.build_root = _strict_owned_directory(build_root, "SCons build root")
        self.project_directory = _strict_owned_directory(
            project_directory, "SCons project directory"
        )
        self.temporary_directory = _strict_private_directory(
            temporary_directory, "SCons temporary directory"
        )
        writable_roots = tuple(
            _strict_owned_directory(path, "SCons authorized input root")
            for path in authorized_input_roots
        )
        immutable_roots = tuple(
            _strict_immutable_directory(path, "SCons immutable input root")
            for path in immutable_input_roots
        )
        roots = (*writable_roots, *immutable_roots)
        if not roots or len(set(roots)) != len(roots):
            raise SconsExecutionTraceError("SCons authorized input roots are empty or duplicated")
        if any(
            _paths_overlap(left, right)
            for index, left in enumerate(roots)
            for right in roots[index + 1 :]
        ):
            raise SconsExecutionTraceError("SCons authorized input roots overlap")
        self.writable_input_roots = writable_roots
        self.immutable_input_roots = immutable_roots
        self.authorized_input_roots = roots
        if not callable(authorized_delegate) or not callable(authorized_escape):
            raise SconsExecutionTraceError("authorized SCons SPAWN boundary is not callable")
        if not authorized_shells or not authorized_tools:
            raise SconsExecutionTraceError("authorized SCons executable set is empty")
        self._authorized_delegate = authorized_delegate
        self._displaced_escape = authorized_escape
        self._escape_callback = self.escape_argument
        executable_roots = tuple(
            _strict_immutable_directory(path, "SCons executable authority root")
            for path in authorized_executable_roots
        )
        if not executable_roots or len(set(executable_roots)) != len(executable_roots):
            raise SconsExecutionTraceError(
                "SCons executable authority roots are empty or duplicated"
            )
        if Path("/") in executable_roots:
            raise SconsExecutionTraceError(
                "SCons executable authority root cannot be the filesystem root"
            )
        if any(
            _paths_overlap(left, right)
            for index, left in enumerate(executable_roots)
            for right in executable_roots[index + 1 :]
        ):
            raise SconsExecutionTraceError("SCons executable authority roots overlap")
        self.executable_authority_roots = executable_roots
        self._authorized_shells: dict[str, dict[str, object]] = {}
        self._authorized_tools: dict[str, dict[str, object]] = {}
        self._authorized_child_environment = _normalized_child_environment(
            authorized_child_environment
        )
        (
            self._authorized_child_environment_sha256,
            _,
        ) = _environment_digest(self._authorized_child_environment)
        if (
            self.binding["buildEnvironmentSha256"]
            != self._authorized_child_environment_sha256
        ):
            raise SconsExecutionTraceError(
                "SCons child environment differs from the bound build environment"
            )
        for source, destination, label in (
            (authorized_shells, self._authorized_shells, "SCons shell"),
            (authorized_tools, self._authorized_tools, "SCons tool"),
        ):
            for path_text, expected_digest in source.items():
                path = Path(path_text)
                if not path.is_absolute() or os.path.normpath(path_text) != path_text:
                    raise SconsExecutionTraceError(f"authorized {label} path is not canonical")
                digest = _hex_digest(expected_digest, f"authorized {label} digest")
                authority = _executable_authority_record(
                    path,
                    f"authorized {label}",
                    self.executable_authority_roots,
                )
                if authority["sha256"] != digest:
                    raise SconsExecutionTraceError(f"authorized {label} digest differs")
                destination[path_text] = authority
        self.trace_path = directory / "scons-execution.jsonl"
        self.response_directory = directory / "responses"
        self.marker_path = directory / "complete.json"
        os.mkdir(self.response_directory, 0o700)
        self._descriptor = os.open(
            self.trace_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        self._lock = threading.Lock()
        self._chain = hashlib.sha256()
        self._bytes = 0
        self._records = 0
        self._display_id = 0
        self._spawn_id = 0
        self._post_id = 0
        self._function_id = 0
        self._sealed = False
        self._closed = False
        self._latest_display: dict[int, dict[str, object]] = {}
        self._pending_display_ids: dict[int, list[int]] = {}
        self._spawn_outputs: dict[str, list[int]] = {}
        self._spawn_output_receipts: dict[str, list[tuple[int, dict[str, object]]]] = {}
        self._spawn_input_receipts: dict[int, list[dict[str, object]]] = {}
        self._plans: dict[tuple[tuple[str, ...], tuple[str, ...]], dict[str, object]] = {}
        self._thread_plans: dict[int, tuple[tuple[str, ...], tuple[str, ...]]] = {}
        self._seen_output_paths: set[str] = set()
        self._pending_output_paths: set[str] = set()
        self._output_producers: dict[str, dict[str, object]] = {}
        self._append(
            {
                **self.binding,
                "authorizedShells": [
                    authority
                    for _, authority in sorted(self._authorized_shells.items())
                ],
                "authorizedTools": [
                    authority
                    for _, authority in sorted(self._authorized_tools.items())
                ],
                "executableAuthorityRoots": [
                    _immutable_root_record(root)
                    for root in self.executable_authority_roots
                ],
                "authorizedChildEnvironmentKeys": sorted(
                    self._authorized_child_environment
                ),
                "authorizedChildEnvironmentSha256": (
                    self._authorized_child_environment_sha256
                ),
                "buildRoot": str(self.build_root),
                "displacedEscape": _delegate_record(self._displaced_escape),
                "displacedSpawn": _delegate_record(self._authorized_delegate),
                "inputRoots": [str(root) for root in self.authorized_input_roots],
                "immutableInputRoots": [
                    _immutable_root_record(root) for root in self.immutable_input_roots
                ],
                "kind": "header",
                "localEvidencePolicy": "owner-controlled-preproduction-nonsignable",
                "projectDirectory": str(self.project_directory),
                "schema": TRACE_SCHEMA,
                "temporaryDirectory": str(self.temporary_directory),
            }
        )
        atexit.register(self.abort_close)

    def escape_argument(self, value: object) -> _TaggedSconsArgument:
        if not isinstance(value, str):
            value = str(value)
        return _TaggedSconsArgument(value)

    def register_executor_plan(
        self,
        target: object,
        source: object,
        actions: Iterable[RegisteredSconsAction],
    ) -> str:
        targets = tuple(_node_paths(target))
        sources = tuple(_node_paths(source))
        effective_sources = tuple(_effective_source_paths(source))
        action_list = tuple(actions)
        if not targets or not action_list:
            raise SconsExecutionTraceError("SCons executor plan is empty")
        if len({action.action_id for action in action_list}) != len(action_list):
            raise SconsExecutionTraceError("SCons executor plan repeats an action ID")
        if any(action.action_type != "command" for action in action_list):
            raise SconsExecutionTraceError(
                "SCons executor plan contains a generic FunctionAction"
            )
        key = (targets, sources)
        plan_record = {
            "actions": [action.record() for action in action_list],
            "effectiveSources": list(effective_sources),
            "sources": list(sources),
            "targets": list(targets),
        }
        plan_sha256 = hashlib.sha256(canonical_json_line(plan_record)).hexdigest()
        with self._lock:
            if key in self._plans:
                raise SconsExecutionTraceError("SCons executor plan is already registered")
            self._plans[key] = {
                "actions": action_list,
                "completed": False,
                "currentDisplayIds": [],
                "currentResponse": None,
                "effectiveSources": effective_sources,
                "index": 0,
                "planSha256": plan_sha256,
                "sources": sources,
                "spawnIds": [],
                "state": "ready",
                "targets": targets,
                "outputPaths": [],
            }
            self._append(
                {
                    **self.binding,
                    "actions": plan_record["actions"],
                    "effectiveSources": list(effective_sources),
                    "kind": "actionPlan",
                    "planSha256": plan_sha256,
                    "sources": list(sources),
                    "targets": list(targets),
                }
            )
        return plan_sha256

    @staticmethod
    def _plan_action(plan: dict[str, object]) -> RegisteredSconsAction:
        actions = plan["actions"]
        index = plan["index"]
        assert isinstance(actions, tuple) and type(index) is int
        if index >= len(actions):
            raise SconsExecutionTraceError("SCons executor emitted an extra action")
        return actions[index]

    def _append(self, record: dict[str, object], *, chain: bool = True) -> None:
        encoded = canonical_json_line(record)
        if self._records >= MAX_RECORDS or self._bytes + len(encoded) > MAX_TRACE_BYTES:
            raise SconsExecutionTraceError("SCons execution trace exceeds its bound")
        offset = 0
        while offset < len(encoded):
            offset += os.write(self._descriptor, encoded[offset:])
        self._records += 1
        self._bytes += len(encoded)
        if chain:
            self._chain.update(encoded)

    @staticmethod
    def _display_parts(display: str) -> tuple[str, Path | None]:
        prefix = "Using tempfile "
        separator = " for command line:\n"
        if display.startswith(prefix):
            marker = display.find(separator, len(prefix))
            if marker < 0:
                raise SconsExecutionTraceError("malformed SCons tempfile display")
            path = Path(display[len(prefix) : marker])
            logical = display[marker + len(separator) :]
            if not path.is_absolute() or not logical or "\n" in logical:
                raise SconsExecutionTraceError("ambiguous SCons tempfile display")
            return logical, path
        return display, None

    def display(self, display: object, target: object, source: object, env: object) -> None:
        del env
        if not isinstance(display, str) or not display:
            raise SconsExecutionTraceError("SCons verbose display is empty")
        raw = display.encode("utf-8", "strict")
        if len(raw) > MAX_COMMAND_BYTES:
            raise SconsExecutionTraceError("SCons verbose display is oversized")
        _no_controls(display, "SCons verbose display", newline=True)
        logical, response_path = self._display_parts(display)
        cwd = Path(os.path.abspath(os.getcwd()))
        if cwd != self.project_directory:
            raise SconsExecutionTraceError("SCons display cwd differs from the sealed project")
        arguments = _parse_command_words(logical)
        response_record = None
        response_authority = None
        if response_path is not None:
            response_path = _beneath(
                Path(os.path.abspath(response_path)),
                (self.temporary_directory,),
                "SCons displayed response file",
            )
            value, status = _read_regular(
                response_path,
                label="SCons displayed response file",
                maximum=MAX_RESPONSE_BYTES,
                private=True,
            )
            response_record = {
                "mtimeNs": status.st_mtime_ns,
                "path": str(response_path),
                "sha256": hashlib.sha256(value).hexdigest(),
                "size": len(value),
            }
            response_authority = (response_path, value, status)
        thread_id = threading.get_ident()
        targets = _node_paths(target)
        sources = _node_paths(source)
        effective_sources = _effective_source_paths(source)
        key = (tuple(targets), tuple(sources))
        with self._lock:
            plan = self._plans.get(key)
            if plan is None:
                raise SconsExecutionTraceError("SCons display has no pre-registered executor plan")
            if tuple(effective_sources) != plan["effectiveSources"]:
                raise SconsExecutionTraceError(
                    "SCons source-to-rfile mapping changed after plan registration"
                )
            active_key = self._thread_plans.get(thread_id)
            if active_key is not None and active_key != key:
                raise SconsExecutionTraceError("SCons thread changed executor before its receipt")
            self._thread_plans[thread_id] = key
            if plan["completed"]:
                raise SconsExecutionTraceError("SCons executor ran after its final receipt")
            action = self._plan_action(plan)
            previous = self._latest_display.get(thread_id)
            continuation = plan["state"] == "awaitingSecondDisplay"
            if continuation:
                if (
                    action.action_type != "command"
                    or response_path is not None
                    or previous is None
                    or previous.get("responseAuthority") is None
                ):
                    raise SconsExecutionTraceError("SCons tempfile display continuation is invalid")
                response_authority_value = previous["responseAuthority"]
                assert isinstance(response_authority_value, tuple)
                response_argument = f"@{response_authority_value[0]}"
                if arguments is None or len(arguments) != 2 or arguments[1] != response_argument:
                    raise SconsExecutionTraceError("SCons tempfile invocation display is not exact")
                plan["state"] = "commandDisplayed"
            else:
                if plan["state"] != "ready":
                    raise SconsExecutionTraceError("SCons emitted a display out of action order")
                if hashlib.sha256(logical.encode("utf-8")).hexdigest() != action.display_sha256:
                    raise SconsExecutionTraceError("SCons action display differs from its sealed plan")
                if action.action_type == "function":
                    if response_path is not None:
                        raise SconsExecutionTraceError("SCons FunctionAction used a response file")
                    plan["state"] = "functionDisplayed"
                else:
                    plan["state"] = (
                        "awaitingSecondDisplay" if response_path is not None else "commandDisplayed"
                    )
            self._display_id += 1
            inherited: dict[str, object] = {}
            if response_authority is None and previous is not None:
                previous_authority = previous.get("responseAuthority")
                if previous_authority is not None:
                    inherited = {
                        "expandedArguments": previous.get("arguments"),
                        "expandedDisplayId": previous.get("displayId"),
                        "responseAuthority": previous_authority,
                    }
            record = {
                **self.binding,
                "arguments": arguments,
                "actionId": action.action_id,
                "actionOrdinal": int(plan["index"]),
                "actionType": action.action_type,
                "cwd": str(cwd),
                "displayId": self._display_id,
                "displaySha256": hashlib.sha256(raw).hexdigest(),
                "effectiveSources": effective_sources,
                "kind": "display",
                "logicalCommand": logical,
                "response": response_record,
                "planSha256": plan["planSha256"],
                "sources": sources,
                "targets": targets,
                **{
                    key: value
                    for key, value in inherited.items()
                    if key != "responseAuthority"
                },
            }
            evidence_record = dict(record)
            evidence_record.pop("logicalCommand")
            evidence_record["logicalCommandSha256"] = hashlib.sha256(
                logical.encode("utf-8")
            ).hexdigest()
            self._append(evidence_record)
            self._pending_display_ids.setdefault(thread_id, []).append(self._display_id)
            current_ids = plan["currentDisplayIds"]
            assert isinstance(current_ids, list)
            current_ids.append(self._display_id)
            if response_authority is not None:
                self._latest_display[thread_id] = {
                    **record,
                    "responseAuthority": response_authority,
                }
            else:
                # The second TempFileMunge display (`tool @path`) retains the
                # authoritative expanded response from the preceding display.
                self._latest_display[thread_id] = {**record, **inherited}
        sys.stdout.write(display + "\n")

    def wrap_function_action(self, function: object) -> Any:
        del function
        raise SconsExecutionTraceError(
            "generic SCons FunctionAction execution is forbidden; suppress or replace it"
        )

    def _capture_response_closure(
        self,
        arguments: list[str],
        *,
        spawn_id: int,
        displayed_authority: tuple[Path, bytes, os.stat_result] | None,
    ) -> tuple[list[str], list[dict[str, object]], list[tuple[Path, bytes, os.stat_result]]]:
        captures: list[dict[str, object]] = []
        authorities: list[tuple[Path, bytes, os.stat_result]] = []
        visited: set[Path] = set()
        aggregate = 0

        def expand(items: list[str], depth: int) -> list[str]:
            nonlocal aggregate
            if depth > MAX_RESPONSE_DEPTH:
                raise SconsExecutionTraceError("SCons response nesting exceeds its bound")
            for index, item in enumerate(items):
                if item.startswith(("-Wa,@", "-Wl,@", "-Wp,@")) or item.startswith(
                    ("-Xassembler=@", "-Xlinker=@", "-Xpreprocessor=@")
                ) or (
                    item in ("-Xassembler", "-Xlinker", "-Xpreprocessor")
                    and index + 1 < len(items)
                    and items[index + 1].startswith("@")
                ):
                    raise SconsExecutionTraceError(
                        "SCons forwarded response files are not an authorized grammar"
                    )
            expanded: list[str] = []
            for item in items:
                response_path = _response_argument(item, self.project_directory)
                if response_path is None:
                    expanded.append(item)
                    continue
                response_path = _beneath(
                    response_path,
                    (self.temporary_directory, self.build_root),
                    "SCons response file",
                )
                if response_path in visited or len(visited) >= MAX_RESPONSE_FILES:
                    raise SconsExecutionTraceError("SCons response graph repeats or exceeds its bound")
                visited.add(response_path)
                private = False
                try:
                    response_path.relative_to(self.temporary_directory)
                    private = True
                except ValueError:
                    pass
                value, status = _read_regular(
                    response_path,
                    label="SCons pre-SPAWN response file",
                    maximum=MAX_RESPONSE_BYTES,
                    private=private,
                )
                aggregate += len(value)
                if aggregate > MAX_RESPONSE_BYTES:
                    raise SconsExecutionTraceError("SCons response closure exceeds its byte bound")
                if displayed_authority is not None and response_path == displayed_authority[0]:
                    expected_path, expected_value, expected_status = displayed_authority
                    stable = (
                        "st_dev",
                        "st_ino",
                        "st_uid",
                        "st_mode",
                        "st_nlink",
                        "st_size",
                        "st_mtime_ns",
                    )
                    if (
                        response_path != expected_path
                        or value != expected_value
                        or any(
                            getattr(status, field) != getattr(expected_status, field)
                            for field in stable
                        )
                    ):
                        raise SconsExecutionTraceError(
                            "SCons response bytes changed after their verbose display"
                        )
                capture_name = f"spawn-{spawn_id:06d}-{len(captures):03d}.rsp"
                _write_exclusive(self.response_directory / capture_name, value)
                tokens = _response_tokens(value)
                captures.append(
                    {
                        "captureName": capture_name,
                        "depth": depth,
                        "mtimeNs": status.st_mtime_ns,
                        "path": str(response_path),
                        "private": private,
                        "sha256": hashlib.sha256(value).hexdigest(),
                        "size": len(value),
                    }
                )
                authorities.append((response_path, value, status))
                expanded.extend(expand(tokens, depth + 1))
            return expanded

        return expand(arguments, 0), captures, authorities

    @staticmethod
    def _stable_authority_equal(
        path: Path,
        expected_value: bytes,
        expected_status: os.stat_result,
        *,
        private: bool,
        label: str,
    ) -> None:
        value, status = _read_regular(
            path,
            label=label,
            maximum=MAX_RESPONSE_BYTES,
            private=private,
        )
        stable = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
        )
        if value != expected_value or any(
            getattr(status, field) != getattr(expected_status, field) for field in stable
        ):
            raise SconsExecutionTraceError(f"{label} changed during direct execution")

    @staticmethod
    def _direct_execute(
        arguments: list[str],
        environment: dict[str, str],
        cwd: Path,
    ) -> int:
        process = subprocess.Popen(
            arguments,
            shell=False,
            executable=None,
            cwd=cwd,
            env=environment,
            close_fds=True,
        )
        return process.wait()

    def run_spawn(
        self,
        delegate: Any,
        shell: object,
        escape: object,
        command: object,
        arguments: object,
        environment: object,
    ) -> int:
        if not callable(delegate) or not isinstance(shell, str) or not isinstance(command, str):
            raise SconsExecutionTraceError("SCons SPAWN boundary is invalid")
        if delegate is not self._authorized_delegate or escape is not self._escape_callback:
            raise SconsExecutionTraceError("SCons SPAWN delegate/escape differs from hook authority")
        cwd = Path(os.path.abspath(os.getcwd()))
        if cwd != self.project_directory:
            raise SconsExecutionTraceError("SCons SPAWN cwd differs from the sealed project")
        escaped_argv = _strict_arguments(arguments)
        decoded_argv = _decode_spawn_arguments(escaped_argv)
        decoded_command = _decode_spawn_argument(command)
        if decoded_argv[0] != decoded_command:
            raise SconsExecutionTraceError("SCons command differs from its decoded argv tool")
        normalized_environment = _normalized_child_environment(environment)
        environment_sha256, environment_count = _environment_digest(
            normalized_environment
        )
        if (
            normalized_environment != self._authorized_child_environment
            or environment_sha256 != self._authorized_child_environment_sha256
        ):
            raise SconsExecutionTraceError(
                "SCons child environment differs from its hook-owned authority"
            )
        resolved_shell = _resolve_program(
            shell, normalized_environment, "SCons shell"
        )
        shell_text = str(resolved_shell)
        if shell_text not in self._authorized_shells or (
            _executable_authority_record(
                resolved_shell,
                "SCons shell",
                self.executable_authority_roots,
            )
            != self._authorized_shells[shell_text]
        ):
            raise SconsExecutionTraceError("SCons shell is not exactly authorized")
        thread_id = threading.get_ident()
        with self._lock:
            plan_key = self._thread_plans.get(thread_id)
            if plan_key is None:
                raise SconsExecutionTraceError("SCons SPAWN has no active executor plan")
            plan = self._plans[plan_key]
            action = self._plan_action(plan)
            cleanup_expected = plan["state"] == "awaitingCleanup"
            if action.action_type != "command" or (
                not cleanup_expected and plan["state"] != "commandDisplayed"
            ):
                raise SconsExecutionTraceError("SCons SPAWN is out of registered action order")
            display = self._latest_display.get(thread_id)
            if display is None:
                raise SconsExecutionTraceError("SCons SPAWN lacks a verbose display hint")
            display_id = display.get("displayId")
            expanded_display_id = display.get("expandedDisplayId")
            display_targets = display.get("targets")
            display_sources = display.get("sources")
            effective_sources = display.get("effectiveSources")
            expanded_arguments = display.get("expandedArguments", display.get("arguments"))
            response_authority = display.get("responseAuthority")
            self._spawn_id += 1
            spawn_id = self._spawn_id
        if (
            not isinstance(display_id, int)
            or not isinstance(display_targets, list)
            or not isinstance(display_sources, list)
            or not isinstance(effective_sources, list)
        ):
            raise SconsExecutionTraceError("SCons SPAWN display authority is malformed")
        cleanup_response_path: str | None = None
        response_records: list[dict[str, object]] = []
        response_authorities: list[tuple[Path, bytes, os.stat_result]] = []
        semantic_arguments = list(decoded_argv)
        output_contract: list[tuple[Path, str]] = []
        output_transitions: list[dict[str, object]] = []
        pre_inputs: list[dict[str, object]] = []
        post_inputs: list[dict[str, object]] = []
        composite_executables: list[dict[str, object]] = []
        linker_map_loads: list[dict[str, object]] = []
        linker_library_bindings: list[dict[str, object]] = []
        command_contract: _CommandContract | None = None
        resolved_tool: Path | None = None
        tool_authority: dict[str, object] | None = None
        tool_text: str | None = None
        shebang: dict[str, object] | None = None
        if cleanup_expected:
            if not isinstance(response_authority, tuple) or len(response_authority) != 3:
                raise SconsExecutionTraceError("SCons response cleanup lacks displayed authority")
            cleanup_path, cleanup_value, cleanup_status = response_authority
            display_arguments = display.get("arguments")
            if (
                decoded_command != "rm"
                or decoded_argv != ["rm", str(cleanup_path)]
                or not isinstance(display_arguments, list)
                or len(display_arguments) != 2
                or display_arguments[1] != f"@{cleanup_path}"
            ):
                raise SconsExecutionTraceError("SCons tempfile cleanup command is not exact")
            self._stable_authority_equal(
                cleanup_path,
                cleanup_value,
                cleanup_status,
                private=True,
                label="SCons response before cleanup",
            )
            cleanup_response_path = str(cleanup_path)
            tool_text = "rm"
        else:
            resolved_tool = _resolve_program(
                decoded_command, normalized_environment, "SCons tool"
            )
            tool_text = str(resolved_tool)
            tool_authority = _executable_authority_record(
                resolved_tool,
                "SCons tool",
                self.executable_authority_roots,
            )
            if (
                tool_text not in self._authorized_tools
                or tool_authority != self._authorized_tools[tool_text]
            ):
                raise SconsExecutionTraceError("SCons tool is not exactly authorized")
            if not os.path.isabs(decoded_argv[0]) or Path(decoded_argv[0]) != resolved_tool:
                raise SconsExecutionTraceError(
                    "SCons direct-exec tool path is not exact and absolute"
                )
            shebang = _shebang_record(
                resolved_tool,
                {**self._authorized_shells, **self._authorized_tools},
                self.executable_authority_roots,
            )
            if display.get("arguments") != decoded_argv:
                raise SconsExecutionTraceError("SCons direct argv differs from its verbose display")
            displayed_tuple = response_authority if isinstance(response_authority, tuple) else None
            semantic_arguments, response_records, response_authorities = self._capture_response_closure(
                decoded_argv,
                spawn_id=spawn_id,
                displayed_authority=displayed_tuple,
            )
            if displayed_tuple is not None:
                outer_path, outer_value, _ = displayed_tuple
                occurrences = [
                    index
                    for index, argument in enumerate(decoded_argv)
                    if _response_argument(argument, self.project_directory) == outer_path
                ]
                if len(occurrences) != 1:
                    raise SconsExecutionTraceError("SCons TempFile response argument is not unique")
                outer_index = occurrences[0]
                outer_expanded = [
                    *decoded_argv[:outer_index],
                    *_response_tokens(outer_value),
                    *decoded_argv[outer_index + 1 :],
                ]
                if not isinstance(expanded_arguments, list) or outer_expanded != expanded_arguments:
                    raise SconsExecutionTraceError(
                        "SCons TempFile bytes differ from their expanded display"
                    )
            elif not isinstance(expanded_arguments, list) or expanded_arguments != decoded_argv:
                raise SconsExecutionTraceError("SCons verbose expansion is inconsistent")
            assert action.tool_kind is not None
            assert resolved_tool is not None
            command_contract = _command_contract(
                action.tool_kind,
                resolved_tool,
                semantic_arguments,
                self.authorized_input_roots,
                (Path(path) for path in effective_sources),
                (Path(path) for path in action.prerequisite_paths),
                action_cwd=self.project_directory,
            )
            output_contract = list(command_contract.outputs)
            direct_input_paths = list(command_contract.inputs)
            for composite_executable in command_contract.composite_executables:
                authority = _executable_authority_record(
                    composite_executable,
                    "SCons composite child executable",
                    self.executable_authority_roots,
                )
                expected_authority = self._authorized_tools.get(
                    str(composite_executable)
                )
                if expected_authority is None or authority != expected_authority:
                    raise SconsExecutionTraceError(
                        "SCons composite child executable is not exactly authorized"
                    )
                composite_executables.append(authority)
            if not set(display_targets) <= {str(path) for path, _ in output_contract}:
                raise SconsExecutionTraceError(
                    "SCons action targets differ from its tool-derived outputs"
                )
            if action.tool_kind != "ranlib" and not set(effective_sources) <= {
                str(path) for path in direct_input_paths
            }:
                raise SconsExecutionTraceError(
                    "SCons action sources differ from its tool-derived inputs"
                )
            with self._lock:
                current_ordinal = int(plan["index"])
                for output_path, role in output_contract:
                    output_text = str(output_path)
                    if output_text in self._pending_output_paths:
                        raise SconsExecutionTraceError(
                            "SCons output has a concurrent producer"
                        )
                    previous = self._output_producers.get(output_text)
                    if previous is None:
                        if output_text in self._seen_output_paths:
                            raise SconsExecutionTraceError(
                                "SCons output ownership history is inconsistent"
                            )
                    elif not (
                        previous.get("planKey") == plan_key
                        and previous.get("actionOrdinal") == current_ordinal - 1
                        and previous.get("role") == "archive"
                        and role == "archiveIndex"
                        and action.tool_kind == "ranlib"
                    ):
                        raise SconsExecutionTraceError(
                            "SCons output is reused outside its exact archive-to-ranlib chain"
                        )
                    self._pending_output_paths.add(output_text)
            for output_path, role in output_contract:
                _beneath(output_path, (self.build_root,), "SCons output")
                previous = self._output_producers.get(str(output_path))
                if previous is None:
                    try:
                        output_path.lstat()
                    except FileNotFoundError:
                        pass
                    else:
                        raise SconsExecutionTraceError("SCons first producer target already exists")
                else:
                    latest_receipts = self._spawn_output_receipts.get(str(output_path), [])
                    if not latest_receipts or latest_receipts[-1][0] != previous.get("spawnId"):
                        raise SconsExecutionTraceError(
                            "SCons chained output lacks its previous producer receipt"
                        )
                    current = _input_receipt(
                        output_path,
                        "SCons chained output before its next producer",
                        immutable_roots=self.immutable_input_roots,
                    )
                    expected = latest_receipts[-1][1]
                    identity_keys = (
                        "device",
                        "inode",
                        "mode",
                        "mtimeNs",
                        "path",
                        "sha256",
                        "size",
                    )
                    if any(current.get(key) != expected.get(key) for key in identity_keys):
                        raise SconsExecutionTraceError(
                            "SCons chained output changed between exact producers"
                        )
                    output_transitions.append(
                        {
                            "fromActionId": previous.get("actionId"),
                            "fromActionOrdinal": previous.get("actionOrdinal"),
                            "fromRole": previous.get("role"),
                            "fromSpawnId": previous.get("spawnId"),
                            "path": str(output_path),
                            "toActionId": action.action_id,
                            "toActionOrdinal": current_ordinal,
                            "toRole": role,
                        }
                    )
            for input_path in direct_input_paths:
                input_path = _beneath(
                    input_path,
                    self.authorized_input_roots,
                    "SCons direct action input",
                )
                pre_inputs.append(
                    _input_receipt(
                        input_path,
                        "SCons direct action input",
                        immutable_roots=self.immutable_input_roots,
                    )
                )
        caught_exception: BaseException | None = None
        caught_traceback = None
        try:
            if cleanup_expected:
                assert isinstance(response_authority, tuple)
                _unlink_exact(response_authority[0], response_authority[2])
                return_status = 0
            else:
                return_status = self._direct_execute(
                    decoded_argv,
                    normalized_environment,
                    self.project_directory,
                )
        except BaseException as error:
            caught_exception = error
            caught_traceback = error.__traceback__
            return_status = None
        if return_status is not None and type(return_status) is not int:
            raise SconsExecutionTraceError("SCons SPAWN returned a non-integer status")
        immediate_outputs: list[dict[str, object]] = []
        try:
            if not cleanup_expected:
                assert resolved_tool is not None and tool_authority is not None
                if (
                    _executable_authority_record(
                        resolved_tool,
                        "SCons tool after execution",
                        self.executable_authority_roots,
                    )
                    != tool_authority
                    or _shebang_record(
                        resolved_tool,
                        {**self._authorized_shells, **self._authorized_tools},
                        self.executable_authority_roots,
                    )
                    != shebang
                ):
                    raise SconsExecutionTraceError(
                        "SCons direct tool authority changed during execution"
                    )
                for authority in composite_executables:
                    lexical_path = Path(str(authority["lexicalPath"]))
                    if (
                        _executable_authority_record(
                            lexical_path,
                            "SCons composite child executable after execution",
                            self.executable_authority_roots,
                        )
                        != authority
                    ):
                        raise SconsExecutionTraceError(
                            "SCons composite child executable changed during execution"
                        )
                for response_path, response_value, response_status in response_authorities:
                    private = False
                    try:
                        response_path.relative_to(self.temporary_directory)
                        private = True
                    except ValueError:
                        pass
                    self._stable_authority_equal(
                        response_path,
                        response_value,
                        response_status,
                        private=private,
                        label="SCons response after direct execution",
                    )
            if return_status == 0:
                output_values: dict[str, bytes] = {}
                for output_path, role in output_contract:
                    value, output_status = _read_regular(
                        output_path,
                        label="immediate SCons SPAWN output",
                        maximum=MAX_OUTPUT_BYTES,
                        private=False,
                    )
                    receipt: dict[str, object] = {
                        "device": output_status.st_dev,
                        "inode": output_status.st_ino,
                        "mode": stat.S_IMODE(output_status.st_mode),
                        "mtimeNs": output_status.st_mtime_ns,
                        "path": str(output_path),
                        "role": role,
                        "sha256": hashlib.sha256(value).hexdigest(),
                        "size": len(value),
                    }
                    output_values[role] = value
                    if role == "dependency":
                        object_path = next(
                            path
                            for path, item_role in output_contract
                            if item_role == "object"
                        )
                        source_path = Path(str(pre_inputs[0]["path"]))
                        dependencies = _parse_dependency_file(
                            value,
                            cwd=self.project_directory,
                            expected_target=object_path,
                            expected_source=source_path,
                        )
                        receipt["dependencies"] = [
                            _input_receipt(
                                _beneath(
                                    dependency,
                                    self.authorized_input_roots,
                                    "compiler dependency",
                                ),
                                "compiler dependency",
                                immutable_roots=self.immutable_input_roots,
                            )
                            for dependency in dependencies
                        ]
                    immediate_outputs.append(receipt)
                if action.tool_kind == "linker":
                    assert command_contract is not None
                    map_value = output_values.get("linkerMap")
                    if map_value is None:
                        raise SconsExecutionTraceError(
                            "SCons linker output lacks its map sidecar"
                        )
                    (
                        linker_map_loads,
                        linker_map_input_paths,
                        linker_library_bindings,
                    ) = _linker_map_load_closure(
                        map_value,
                        authorized_input_roots=self.authorized_input_roots,
                        direct_inputs=command_contract.inputs,
                        library_requests=command_contract.link_libraries,
                    )
                    post_inputs = [
                        _input_receipt(
                            path,
                            "SCons linker map-discovered input",
                            immutable_roots=self.immutable_input_roots,
                        )
                        for path in linker_map_input_paths
                    ]
        except BaseException as error:
            if caught_exception is not None:
                raise
            caught_exception = error
            caught_traceback = error.__traceback__
        record = {
            **self.binding,
            "actionId": action.action_id,
            "actionOrdinal": int(plan["index"]),
            "cleanupResponsePath": cleanup_response_path,
            "compositeExecutables": composite_executables,
            "cwd": str(cwd),
            "displacedDelegate": _delegate_record(delegate),
            "displayId": display_id,
            "effectiveSources": effective_sources,
            "expandedDisplayId": expanded_display_id,
            "displaySources": display_sources,
            "displayTargets": display_targets,
            "environmentEntryCount": environment_count,
            "environmentSha256": environment_sha256,
            "executionMode": "owned-direct-v1" if not cleanup_expected else "owned-unlink-v1",
            "exception": caught_exception is not None,
            "expandedArguments": semantic_arguments,
            "escapedArgumentsSha256": hashlib.sha256(
                canonical_json_line([str(argument) for argument in escaped_argv])
            ).hexdigest(),
            "kind": "spawn",
            "immediateOutputs": immediate_outputs,
            "linkerLibraryBindings": linker_library_bindings,
            "linkerMapLoads": linker_map_loads,
            "outputCandidates": [
                {"path": str(path), "role": role} for path, role in output_contract
            ],
            "outputTransitions": output_transitions,
            "preInputs": pre_inputs,
            "postDiscoveredInputs": post_inputs,
            "responseFiles": response_records,
            "returnStatus": return_status,
            "receiptValidationFailed": caught_exception is not None and return_status == 0,
            "resolvedShell": shell_text,
            "resolvedTool": tool_text,
            "shebang": shebang,
            "shell": shell,
            "spawnId": spawn_id,
            "tool": decoded_command,
            "toolKind": None if cleanup_expected else action.tool_kind,
            "planSha256": plan["planSha256"],
        }
        if cleanup_expected or response_records:
            record["decodedArguments"] = decoded_argv
        with self._lock:
            self._append(record)
            if caught_exception is None and return_status == 0:
                plan_spawn_ids = plan["spawnIds"]
                assert isinstance(plan_spawn_ids, list)
                plan_spawn_ids.append(spawn_id)
                self._spawn_input_receipts[spawn_id] = [*pre_inputs, *post_inputs]
                for (output_path, _), receipt in zip(
                    output_contract, immediate_outputs, strict=True
                ):
                    output = str(output_path)
                    self._seen_output_paths.add(output)
                    plan_output_paths = plan["outputPaths"]
                    assert isinstance(plan_output_paths, list)
                    if output not in plan_output_paths:
                        plan_output_paths.append(output)
                    self._spawn_outputs.setdefault(output, []).append(spawn_id)
                    self._spawn_output_receipts.setdefault(output, []).append(
                        (spawn_id, receipt)
                    )
                    self._output_producers[output] = {
                        "actionId": action.action_id,
                        "actionOrdinal": int(plan["index"]),
                        "planKey": plan_key,
                        "role": receipt.get("role"),
                        "spawnId": spawn_id,
                    }
                    self._pending_output_paths.discard(output)
                if cleanup_expected or response_authority is None:
                    plan["index"] = int(plan["index"]) + 1
                    plan["state"] = "ready"
                    self._latest_display.pop(thread_id, None)
                else:
                    plan["state"] = "awaitingCleanup"
        if caught_exception is not None:
            raise caught_exception.with_traceback(caught_traceback)
        assert return_status is not None
        return return_status

    def executor_post_action(self, target: object, source: object, env: object) -> int:
        del env
        targets = _node_paths(target)
        effective_sources = _node_paths(source)
        thread_id = threading.get_ident()
        with self._lock:
            active_key = self._thread_plans.get(thread_id)
            plan = self._plans.get(active_key) if active_key is not None else None
            if (
                plan is None
                or tuple(targets) != plan["targets"]
                or tuple(effective_sources) != plan["effectiveSources"]
            ):
                raise SconsExecutionTraceError("SCons post receipt has no exact executor plan")
            planned_sources = list(plan["sources"])
            actions = plan["actions"]
            assert isinstance(actions, tuple)
            if plan["state"] != "ready" or int(plan["index"]) != len(actions):
                raise SconsExecutionTraceError("SCons executor did not complete its exact action plan")
            plan_output_paths = list(plan["outputPaths"])
            plan_spawn_ids = list(plan["spawnIds"])
            display_ids = list(plan["currentDisplayIds"])
            if display_ids != list(self._pending_display_ids.get(thread_id, ())):
                raise SconsExecutionTraceError("SCons executor display history is not exact")
        if not set(targets) <= set(plan_output_paths):
            raise SconsExecutionTraceError("SCons executor target lacks a command producer")
        outputs: list[dict[str, object]] = []
        for spawn_id in plan_spawn_ids:
            for receipt in self._spawn_input_receipts.get(spawn_id, []):
                path = str(receipt.get("path"))
                if spawn_id in self._spawn_outputs.get(path, []):
                    continue
                current = _input_receipt(
                    Path(path),
                    "SCons input at executor completion",
                    immutable_roots=self.immutable_input_roots,
                )
                if current != receipt:
                    raise SconsExecutionTraceError(
                        "SCons action input changed before its executor receipt"
                    )
        for target_path in plan_output_paths:
            value, status = _read_regular(
                Path(target_path),
                label="SCons executor final output",
                maximum=MAX_OUTPUT_BYTES,
                private=False,
            )
            ids = self._spawn_outputs.get(target_path, [])
            receipts = self._spawn_output_receipts.get(target_path, [])
            if not ids or not receipts or receipts[-1][0] != ids[-1]:
                raise SconsExecutionTraceError("SCons output lacks its latest producer receipt")
            latest = receipts[-1][1]
            digest = hashlib.sha256(value).hexdigest()
            if (
                latest.get("sha256") != digest
                or latest.get("size") != len(value)
                or latest.get("device") != status.st_dev
                or latest.get("inode") != status.st_ino
                or latest.get("mode") != stat.S_IMODE(status.st_mode)
                or latest.get("mtimeNs") != status.st_mtime_ns
            ):
                raise SconsExecutionTraceError(
                    "SCons output changed after its latest successful SPAWN"
                )
            output_record: dict[str, object] = {
                "device": status.st_dev,
                "inode": status.st_ino,
                "mode": stat.S_IMODE(status.st_mode),
                "mtimeNs": status.st_mtime_ns,
                "path": target_path,
                "role": latest.get("role"),
                "sha256": digest,
                "size": len(value),
            }
            if latest.get("role") == "dependency":
                dependency_receipts = latest.get("dependencies")
                if not isinstance(dependency_receipts, list):
                    raise SconsExecutionTraceError("compiler dependency receipt is missing")
                current_dependencies = [
                    _input_receipt(
                        Path(str(item.get("path"))),
                        "compiler dependency at executor completion",
                        immutable_roots=self.immutable_input_roots,
                    )
                    for item in dependency_receipts
                    if isinstance(item, dict)
                ]
                if len(current_dependencies) != len(dependency_receipts) or any(
                    current != expected
                    for current, expected in zip(
                        current_dependencies, dependency_receipts, strict=True
                    )
                ):
                    raise SconsExecutionTraceError(
                        "compiler dependency changed before its executor receipt"
                    )
                output_record["dependencyCount"] = len(dependency_receipts)
                output_record["dependenciesSha256"] = hashlib.sha256(
                    canonical_json_line(dependency_receipts)
                ).hexdigest()
            outputs.append(output_record)
        with self._lock:
            self._post_id += 1
            self._append(
                {
                    **self.binding,
                    "actionIds": [action.action_id for action in actions],
                    "displayIds": display_ids,
                    "effectiveSources": effective_sources,
                    "kind": "executorPostAction",
                    "outputs": outputs,
                    "planSha256": plan["planSha256"],
                    "postId": self._post_id,
                    "sources": planned_sources,
                    "spawnIds": plan_spawn_ids,
                    "targets": targets,
                }
            )
            self._latest_display.pop(thread_id, None)
            self._pending_display_ids.pop(thread_id, None)
            self._thread_plans.pop(thread_id, None)
            plan["completed"] = True
        return 0

    def post_action(self, target: object, source: object, env: object) -> int:
        """Compatibility name; enforces the exact registered executor plan."""

        return self.executor_post_action(target, source, env)

    def terminal_output_records(self) -> list[dict[str, object]]:
        """Revalidate every latest produced output at the terminal barrier."""

        with self._lock:
            if (
                self._sealed
                or self._closed
                or self._latest_display
                or self._pending_display_ids
                or self._thread_plans
                or self._pending_output_paths
                or not self._plans
                or any(not bool(plan["completed"]) for plan in self._plans.values())
            ):
                raise SconsExecutionTraceError(
                    "SCons terminal output inventory has an incomplete executor"
                )
            expected: list[tuple[str, dict[str, object]]] = []
            for path in sorted(self._output_producers, key=os.fsencode):
                receipts = self._spawn_output_receipts.get(path, [])
                producer = self._output_producers[path]
                if not receipts or receipts[-1][0] != producer.get("spawnId"):
                    raise SconsExecutionTraceError(
                        "SCons terminal output lacks its latest producer receipt"
                    )
                expected.append((path, dict(receipts[-1][1])))
        result: list[dict[str, object]] = []
        for path_text, receipt in expected:
            value, status = _read_regular(
                Path(path_text),
                label="SCons terminal output",
                maximum=MAX_OUTPUT_BYTES,
                private=False,
            )
            current = {
                "device": status.st_dev,
                "inode": status.st_ino,
                "mode": stat.S_IMODE(status.st_mode),
                "mtimeNs": status.st_mtime_ns,
                "path": path_text,
                "role": receipt.get("role"),
                "sha256": hashlib.sha256(value).hexdigest(),
                "size": len(value),
            }
            for key in ("device", "inode", "mode", "mtimeNs", "path", "role", "sha256", "size"):
                if current.get(key) != receipt.get(key):
                    raise SconsExecutionTraceError(
                        "SCons output changed after its executor post receipt"
                    )
            result.append(current)
        return result

    def seal(self) -> dict[str, object]:
        with self._lock:
            if self._sealed or self._closed:
                raise SconsExecutionTraceError("SCons execution trace is already finalized")
            if (
                self._latest_display
                or self._pending_display_ids
                or self._thread_plans
                or not self._plans
                or any(not bool(plan["completed"]) for plan in self._plans.values())
            ):
                raise SconsExecutionTraceError("SCons execution trace has an unreceipted action")
            trailer = {
                **self.binding,
                "chainSha256": self._chain.hexdigest(),
                "displayCount": self._display_id,
                "functionCount": self._function_id,
                "kind": "trailer",
                "postCount": self._post_id,
                "recordCountBeforeTrailer": self._records,
                "schema": TRACE_SCHEMA,
                "spawnCount": self._spawn_id,
            }
            self._append(trailer, chain=False)
            os.fsync(self._descriptor)
            os.close(self._descriptor)
            self._closed = True
            trace_sha256, trace_size, _ = _hash_regular(
                self.trace_path,
                label="sealed SCons execution trace",
                maximum=MAX_TRACE_BYTES,
                private=True,
            )
            marker = {
                **self.binding,
                "chainSha256": trailer["chainSha256"],
                "recordCount": self._records,
                "schema": TRACE_SCHEMA,
                "signingPolicy": "owner-controlled-preproduction-nonsignable",
                "traceSha256": trace_sha256,
                "traceSize": trace_size,
            }
            _write_exclusive(self.marker_path, canonical_json_line(marker))
            _directory_fsync(self.response_directory)
            _directory_fsync(self.directory)
            self._sealed = True
            return marker

    def seal_action(self, target: object, source: object, env: object) -> int:
        del source, env
        marker_targets = _node_paths(target)
        if marker_targets != [str(self.marker_path)]:
            raise SconsExecutionTraceError("SCons trace seal target is not exact")
        self.seal()
        return 0

    def abort_close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                os.fsync(self._descriptor)
            finally:
                os.close(self._descriptor)
                self._closed = True


def install_scons_execution_trace(env: Any, evidence_directory: Path, **bindings: object) -> SconsExecutionTraceWriter:
    if env.get("PRINT_CMD_LINE_FUNC") is not None:
        raise SconsExecutionTraceError("another PRINT_CMD_LINE_FUNC is already installed")
    delegate = env.get("SPAWN")
    escape = env.get("ESCAPE")
    if not callable(delegate) or not callable(escape):
        raise SconsExecutionTraceError("SCons construction environment lacks SPAWN/ESCAPE")
    if "authorized_delegate" in bindings or "authorized_escape" in bindings:
        raise SconsExecutionTraceError("SCons delegate authority is hook-owned")
    writer = SconsExecutionTraceWriter(  # type: ignore[arg-type]
        evidence_directory,
        authorized_delegate=delegate,
        authorized_escape=escape,
        **bindings,
    )
    env["PRINT_CMD_LINE_FUNC"] = writer.display
    env["ESCAPE"] = writer._escape_callback

    def spawn(shell: object, escape: object, command: object, arguments: object, child_env: object) -> int:
        return writer.run_spawn(delegate, shell, escape, command, arguments, child_env)

    def pspawn(*args: object, **kwargs: object) -> int:
        del args, kwargs
        raise SconsExecutionTraceError(
            "SCons PSPAWN/SConf execution is forbidden after trace installation"
        )

    env["SPAWN"] = spawn
    env["PSPAWN"] = pspawn
    env["RANGELINK_SCONS_EXECUTION_TRACE_WRITER"] = writer
    return writer
