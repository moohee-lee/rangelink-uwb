#!/usr/bin/env python3
"""Private, fail-closed capture of expanded SCons action display commands.

This module is deliberately not wired into the production PlatformIO build yet.
It is the Option-B prototype for a sealed ``pre:`` extra-script.  SCons calls
``PRINT_CMD_LINE_FUNC`` immediately before an action.  With verbose output,
``TempFileMunge`` supplies the full expanded logical command and the temporary
response-file path.  The writer preserves both the logical command and an
O_EXCL copy of every response file in a private evidence directory.

The trace is local preproduction evidence only.  A successful PlatformIO exit,
post-action output hashes, and an immutable/attested builder are still required
before any production-signable claim can be made.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import sys
import threading
from typing import Any, Iterable


TRACE_SCHEMA = 1
MAXIMUM_RECORDS = 200_000
MAXIMUM_TRACE_BYTES = 256 * 1024 * 1024
MAXIMUM_COMMAND_BYTES = 8 * 1024 * 1024
MAXIMUM_RESPONSE_BYTES = 64 * 1024 * 1024


class SconsTraceError(RuntimeError):
    """Raised when a SCons action cannot be captured without ambiguity."""


def _canonical_json(value: object) -> bytes:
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


def _reject_controls(value: str, label: str, *, allow_newline: bool = False) -> None:
    for character in value:
        codepoint = ord(character)
        if character == "\n" and allow_newline:
            continue
        if codepoint < 0x20 or codepoint == 0x7F:
            raise SconsTraceError(f"{label} contains a control character")


def _node_path(node: object) -> str:
    getter = getattr(node, "get_abspath", None)
    if callable(getter):
        value = getter()
    else:
        value = os.fspath(node)
    if not isinstance(value, str) or not value:
        raise SconsTraceError("SCons target/source path is invalid")
    _reject_controls(value, "SCons target/source path")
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
    return [_node_path(node) for node in values]


def _read_regular_private(path: Path, maximum: int) -> tuple[bytes, os.stat_result]:
    try:
        before = path.lstat()
    except OSError as error:
        raise SconsTraceError(f"response file cannot be inspected: {error}") from error
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or stat.S_IMODE(before.st_mode) & 0o077
        or before.st_size < 0
        or before.st_size > maximum
    ):
        raise SconsTraceError("response file is not a private trusted regular file")
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SconsTraceError(f"response file cannot be securely opened: {error}") from error
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SconsTraceError("response file identity changed while opening")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise SconsTraceError("response file exceeds the capture limit")
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if any(getattr(opened, field) != getattr(after, field) for field in stable):
            raise SconsTraceError("response file changed while being captured")
        return b"".join(chunks), after
    finally:
        os.close(descriptor)


def _read_owned_output(path: Path, maximum: int) -> tuple[bytes, os.stat_result]:
    try:
        before = path.lstat()
    except OSError as error:
        raise SconsTraceError(f"SCons output cannot be inspected: {error}") from error
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or stat.S_IMODE(before.st_mode) & 0o022
        or before.st_size < 0
        or before.st_size > maximum
    ):
        raise SconsTraceError("SCons output is not a trusted owner regular file")
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SconsTraceError("SCons output identity changed while opening")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise SconsTraceError("SCons output exceeds the receipt limit")
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if any(getattr(opened, field) != getattr(after, field) for field in stable):
            raise SconsTraceError("SCons output changed while hashing its receipt")
        return b"".join(chunks), after
    finally:
        os.close(descriptor)


def _write_exclusive(path: Path, value: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        offset = 0
        while offset < len(value):
            offset += os.write(descriptor, value[offset:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _split_tempfile_display(display: str) -> tuple[str, Path | None]:
    prefix = "Using tempfile "
    separator = " for command line:\n"
    if display.startswith(prefix):
        marker = display.find(separator, len(prefix))
        if marker < 0:
            raise SconsTraceError("SCons tempfile command display is malformed")
        response = display[len(prefix) : marker]
        logical = display[marker + len(separator) :]
        _reject_controls(response, "SCons response path")
        if not response or not os.path.isabs(response):
            raise SconsTraceError("SCons response path is not absolute")
        if not logical or "\n" in logical or "\r" in logical:
            raise SconsTraceError("SCons expanded tempfile command is not one logical line")
        return logical, Path(response)
    return display, None


class SconsActionTraceWriter:
    """Append-only trace writer suitable for ``PRINT_CMD_LINE_FUNC``."""

    def __init__(
        self,
        trace_path: Path,
        *,
        invocation_nonce: str,
        image_role: int,
        release_spec_sha256: str,
        maximum_records: int = MAXIMUM_RECORDS,
        maximum_bytes: int = MAXIMUM_TRACE_BYTES,
    ) -> None:
        if (
            not isinstance(invocation_nonce, str)
            or len(invocation_nonce) != 64
            or any(character not in "0123456789abcdef" for character in invocation_nonce)
        ):
            raise SconsTraceError("trace invocation nonce must be lowercase SHA-256 hex")
        if type(image_role) is not int or image_role not in (1, 2, 3):
            raise SconsTraceError("trace image role must be exactly 1, 2 or 3")
        if (
            not isinstance(release_spec_sha256, str)
            or len(release_spec_sha256) != 64
            or any(character not in "0123456789abcdef" for character in release_spec_sha256)
        ):
            raise SconsTraceError("trace release-spec digest must be lowercase SHA-256 hex")
        if type(maximum_records) is not int or not 1 <= maximum_records <= MAXIMUM_RECORDS:
            raise SconsTraceError("trace record limit is invalid")
        if type(maximum_bytes) is not int or not 4096 <= maximum_bytes <= MAXIMUM_TRACE_BYTES:
            raise SconsTraceError("trace byte limit is invalid")

        trace = trace_path.resolve(strict=False)
        parent = trace.parent.resolve(strict=True)
        parent_status = parent.stat()
        if (
            not parent.is_dir()
            or parent_status.st_uid != os.getuid()
            or stat.S_IMODE(parent_status.st_mode) != 0o700
            or trace.parent != parent
            or trace.name in ("", ".", "..")
        ):
            raise SconsTraceError("trace parent must be an exact private owner directory")
        response_directory = parent / f"{trace.name}.responses"
        os.mkdir(response_directory, 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        self._descriptor = os.open(trace, flags, 0o600)
        self._trace_path = trace
        self._response_directory = response_directory
        self._lock = threading.Lock()
        self._closed = False
        self._sequence = 0
        self._byte_count = 0
        self._maximum_records = maximum_records
        self._maximum_bytes = maximum_bytes
        self._chain = hashlib.sha256()
        self._pending_tempfile_actions: dict[int, dict[str, object]] = {}
        self._thread_action_groups: dict[int, dict[str, object]] = {}
        self._spawn_count = 0
        self._post_receipt_count = 0
        self._binding = {
            "imageRole": image_role,
            "invocationNonce": invocation_nonce,
            "releaseSpecSha256": release_spec_sha256,
        }
        self._append(
            {
                **self._binding,
                "kind": "header",
                "schema": TRACE_SCHEMA,
            },
            include_in_chain=True,
        )
        atexit.register(self.close)

    @property
    def trace_path(self) -> Path:
        return self._trace_path

    def _append(self, record: dict[str, Any], *, include_in_chain: bool) -> None:
        encoded = _canonical_json(record)
        if self._byte_count + len(encoded) > self._maximum_bytes:
            raise SconsTraceError("SCons trace exceeds its byte limit")
        offset = 0
        while offset < len(encoded):
            offset += os.write(self._descriptor, encoded[offset:])
        self._byte_count += len(encoded)
        if include_in_chain:
            self._chain.update(encoded)

    def _register_action_intent(
        self,
        thread_identity: int,
        record: dict[str, object],
        response_authority: tuple[Path, bytes, os.stat_result] | None,
    ) -> None:
        targets = record["targets"]
        sources = record["sources"]
        group = self._thread_action_groups.get(thread_identity)
        if group is None:
            group = {
                "actions": [],
                "sources": sources,
                "targets": targets,
            }
            self._thread_action_groups[thread_identity] = group
        elif group["targets"] != targets or group["sources"] != sources:
            raise SconsTraceError(
                "SCons began a different target before the prior post receipt"
            )
        action_state = {
            "responseAuthority": response_authority,
            "sequence": record["sequence"],
            "spawnCount": 0,
            "spawnStatuses": [],
        }
        actions = group["actions"]
        if not isinstance(actions, list):
            raise SconsTraceError("internal SCons trace action state is invalid")
        actions.append(action_state)
        self._append(record, include_in_chain=True)

    @staticmethod
    def _environment_digest(environment: object) -> tuple[str, int]:
        if not isinstance(environment, dict):
            raise SconsTraceError("SCons spawn environment is not a dictionary")
        digest = hashlib.sha256()
        count = 0
        for key in sorted(environment):
            value = environment[key]
            if not isinstance(key, str) or not isinstance(value, str):
                raise SconsTraceError("SCons spawn environment is not normalized text")
            _reject_controls(key, "SCons spawn environment key")
            _reject_controls(value, "SCons spawn environment value")
            digest.update(key.encode("utf-8", "strict"))
            digest.update(b"\x00")
            digest.update(value.encode("utf-8", "strict"))
            digest.update(b"\x00")
            count += 1
        return digest.hexdigest(), count

    def run_spawn(
        self,
        original_spawn: Any,
        shell: object,
        escape: object,
        command: object,
        arguments: object,
        environment: object,
    ) -> int:
        """Wrap the actual SCons SPAWN boundary and receipt its exit status."""

        if not callable(original_spawn):
            raise SconsTraceError("original SCons SPAWN is not callable")
        if not isinstance(shell, str) or not isinstance(command, str):
            raise SconsTraceError("SCons SPAWN shell/command is not normalized text")
        if not isinstance(arguments, (list, tuple)) or not arguments:
            raise SconsTraceError("SCons SPAWN argv is empty or not a sequence")
        spawn_arguments: list[str] = []
        for argument in arguments:
            if not isinstance(argument, str) or "\x00" in argument or "\r" in argument:
                raise SconsTraceError("SCons SPAWN argv contains invalid bytes")
            spawn_arguments.append(argument)
        environment_sha256, environment_count = self._environment_digest(environment)
        thread_identity = threading.get_ident()
        with self._lock:
            group = self._thread_action_groups.get(thread_identity)
            if group is None:
                raise SconsTraceError("SCons SPAWN has no paired action intent")
            actions = group.get("actions")
            if not isinstance(actions, list) or not actions:
                raise SconsTraceError("SCons SPAWN action group is empty")
            action = actions[-1]
            if not isinstance(action, dict):
                raise SconsTraceError("SCons SPAWN action state is invalid")
            response_authority = action.get("responseAuthority")
            response_digests: list[str] = []
            if response_authority is not None:
                if (
                    not isinstance(response_authority, tuple)
                    or len(response_authority) != 3
                    or not isinstance(response_authority[0], Path)
                    or not isinstance(response_authority[1], bytes)
                ):
                    raise SconsTraceError("SCons response authority is invalid")
                response_path, expected_value, expected_status = response_authority
                current_value, current_status = _read_regular_private(
                    response_path, MAXIMUM_RESPONSE_BYTES
                )
                stable = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns")
                if current_value != expected_value or any(
                    getattr(current_status, field) != getattr(expected_status, field)
                    for field in stable
                ):
                    raise SconsTraceError("SCons response file changed before SPAWN")
                if not any(str(response_path) in argument for argument in spawn_arguments):
                    raise SconsTraceError("SCons SPAWN argv does not consume its response file")
                response_digests.append(hashlib.sha256(expected_value).hexdigest())
            spawn_index = int(action["spawnCount"]) + 1
            action["spawnCount"] = spawn_index
            action_sequence = action["sequence"]

        caught: BaseException | None = None
        try:
            status = original_spawn(shell, escape, command, spawn_arguments, environment)
        except BaseException as error:
            caught = error
            status = None
        if status is not None and type(status) is not int:
            raise SconsTraceError("SCons SPAWN returned a non-integer status")
        receipt = {
            **self._binding,
            "actionSequence": action_sequence,
            "arguments": spawn_arguments,
            "command": command,
            "environmentEntryCount": environment_count,
            "environmentSha256": environment_sha256,
            "exception": caught is not None,
            "kind": "spawn",
            "responseSha256": response_digests,
            "returnStatus": status,
            "shell": shell,
            "spawnIndex": spawn_index,
        }
        with self._lock:
            group = self._thread_action_groups.get(thread_identity)
            if group is None:
                raise SconsTraceError("SCons action group disappeared during SPAWN")
            actions = group["actions"]
            if not isinstance(actions, list) or not actions:
                raise SconsTraceError("SCons action group disappeared during SPAWN")
            current = actions[-1]
            if not isinstance(current, dict) or current.get("sequence") != action_sequence:
                raise SconsTraceError("SCons action changed while SPAWN was running")
            statuses = current.get("spawnStatuses")
            if not isinstance(statuses, list):
                raise SconsTraceError("SCons spawn status state is invalid")
            statuses.append(status)
            self._spawn_count += 1
            self._append(receipt, include_in_chain=True)
        if caught is not None:
            raise caught
        assert status is not None
        return status

    def post_action(self, target: object, source: object, env: object) -> int:
        """SCons post-action callback that hashes outputs after successful actions."""

        del env
        target_paths = _node_paths(target)
        source_paths = _node_paths(source)
        thread_identity = threading.get_ident()
        with self._lock:
            group = self._thread_action_groups.get(thread_identity)
            if group is None:
                raise SconsTraceError("SCons post receipt has no paired action group")
            if group["targets"] != target_paths or group["sources"] != source_paths:
                raise SconsTraceError("SCons post receipt target/source differs from its actions")
            actions = group.get("actions")
            if not isinstance(actions, list) or not actions:
                raise SconsTraceError("SCons post receipt action group is empty")
            action_sequences: list[int] = []
            spawn_count = 0
            for action in actions:
                if not isinstance(action, dict):
                    raise SconsTraceError("SCons post receipt action state is invalid")
                statuses = action.get("spawnStatuses")
                if not isinstance(statuses, list) or not statuses:
                    raise SconsTraceError(
                        "FunctionAction/non-SPAWN action requires a separate explicit receipt"
                    )
                if any(type(status) is not int or status != 0 for status in statuses):
                    raise SconsTraceError("SCons post receipt follows a failed SPAWN")
                action_sequences.append(int(action["sequence"]))
                spawn_count += len(statuses)
        outputs: list[dict[str, object]] = []
        for path_text in target_paths:
            path = Path(path_text)
            value, status = _read_owned_output(path, 256 * 1024 * 1024)
            outputs.append(
                {
                    "device": status.st_dev,
                    "inode": status.st_ino,
                    "mode": stat.S_IMODE(status.st_mode),
                    "mtimeNs": status.st_mtime_ns,
                    "path": path_text,
                    "sha256": hashlib.sha256(value).hexdigest(),
                    "size": len(value),
                }
            )
        receipt = {
            **self._binding,
            "actionSequences": action_sequences,
            "kind": "postAction",
            "outputs": outputs,
            "sources": source_paths,
            "spawnCount": spawn_count,
            "targets": target_paths,
        }
        with self._lock:
            current = self._thread_action_groups.get(thread_identity)
            if current is not group:
                raise SconsTraceError("SCons action group changed while hashing outputs")
            self._post_receipt_count += 1
            self._append(receipt, include_in_chain=True)
            del self._thread_action_groups[thread_identity]
        return 0

    def __call__(self, display: object, targets: object, sources: object, env: object) -> None:
        del env
        if not isinstance(display, str) or not display:
            raise SconsTraceError("SCons action display is empty or not text")
        encoded_display = display.encode("utf-8", "strict")
        if len(encoded_display) > MAXIMUM_COMMAND_BYTES:
            raise SconsTraceError("SCons action display exceeds the capture limit")
        _reject_controls(display, "SCons action display", allow_newline=True)
        logical_command, response_path = _split_tempfile_display(display)
        if "\n" in logical_command or "\r" in logical_command:
            argv: list[str] | None = None
        else:
            try:
                argv = shlex.split(logical_command, posix=True)
            except ValueError:
                argv = None

        target_paths = _node_paths(targets)
        source_paths = _node_paths(sources)
        thread_identity = threading.get_ident()
        with self._lock:
            if self._closed:
                raise SconsTraceError("SCons trace is already closed")
            if response_path is not None:
                if thread_identity in self._pending_tempfile_actions:
                    raise SconsTraceError("SCons emitted nested tempfile action displays")
                if self._sequence >= self._maximum_records:
                    raise SconsTraceError("SCons trace exceeds its record limit")
                self._sequence += 1
                response_value, response_status = _read_regular_private(
                    response_path, MAXIMUM_RESPONSE_BYTES
                )
                capture_name = f"{self._sequence:06d}-00.bin"
                _write_exclusive(self._response_directory / capture_name, response_value)
                self._pending_tempfile_actions[thread_identity] = {
                    **self._binding,
                    "argv": argv,
                    "commandSha256": hashlib.sha256(
                        logical_command.encode("utf-8", "strict")
                    ).hexdigest(),
                    "cwd": os.path.abspath(os.getcwd()),
                    "expandedDisplaySha256": hashlib.sha256(encoded_display).hexdigest(),
                    "kind": "action",
                    "logicalCommand": logical_command,
                    "responseFiles": [
                        {
                            "captureName": capture_name,
                            "mtimeNs": response_status.st_mtime_ns,
                            "originalPathSha256": hashlib.sha256(
                                os.fsencode(response_path)
                            ).hexdigest(),
                            "sha256": hashlib.sha256(response_value).hexdigest(),
                            "size": len(response_value),
                        }
                    ],
                    "sequence": self._sequence,
                    "sources": source_paths,
                    "targets": target_paths,
                    "_responseAuthority": (
                        response_path,
                        response_value,
                        response_status,
                    ),
                }
                record = None
            else:
                pending = self._pending_tempfile_actions.pop(thread_identity, None)
                if pending is not None:
                    if pending["targets"] != target_paths or pending["sources"] != source_paths:
                        raise SconsTraceError(
                            "SCons tempfile invocation differs from its expanded target/source"
                        )
                    pending["invocationArgv"] = argv
                    pending["invocationCommand"] = logical_command
                    pending["invocationDisplaySha256"] = hashlib.sha256(
                        encoded_display
                    ).hexdigest()
                    response_authority = pending.pop("_responseAuthority", None)
                    record = pending
                else:
                    if self._sequence >= self._maximum_records:
                        raise SconsTraceError("SCons trace exceeds its record limit")
                    self._sequence += 1
                    record = {
                        **self._binding,
                        "argv": argv,
                        "commandSha256": hashlib.sha256(
                            logical_command.encode("utf-8", "strict")
                        ).hexdigest(),
                        "cwd": os.path.abspath(os.getcwd()),
                        "expandedDisplaySha256": hashlib.sha256(
                            encoded_display
                        ).hexdigest(),
                        "invocationArgv": argv,
                        "invocationCommand": logical_command,
                        "invocationDisplaySha256": hashlib.sha256(
                            encoded_display
                        ).hexdigest(),
                        "kind": "action",
                        "logicalCommand": logical_command,
                        "responseFiles": [],
                        "sequence": self._sequence,
                        "sources": source_paths,
                        "targets": target_paths,
                    }
            if record is not None:
                self._register_action_intent(
                    thread_identity,
                    record,
                    response_authority if pending is not None else None,
                )
        # Preserve PlatformIO/SCons verbose output.  The private JSONL is the
        # evidence authority; stdout remains only a user-facing diagnostic.
        sys.stdout.write(display + "\n")

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            if self._pending_tempfile_actions:
                raise SconsTraceError("SCons trace ended with an incomplete tempfile action")
            if self._thread_action_groups:
                raise SconsTraceError("SCons trace ended without an output post receipt")
            trailer = {
                **self._binding,
                "chainSha256": self._chain.hexdigest(),
                "kind": "trailer",
                "postReceiptCount": self._post_receipt_count,
                "recordCount": self._sequence,
                "schema": TRACE_SCHEMA,
                "spawnCount": self._spawn_count,
            }
            self._append(trailer, include_in_chain=False)
            os.fsync(self._descriptor)
            os.close(self._descriptor)
            directory_descriptor = os.open(
                self._response_directory,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
            )
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)
            parent_descriptor = os.open(
                self._trace_path.parent,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
            )
            try:
                os.fsync(parent_descriptor)
            finally:
                os.close(parent_descriptor)
            self._closed = True


def install_scons_action_trace(
    env: Any,
    trace_path: Path,
    *,
    invocation_nonce: str,
    image_role: int,
    release_spec_sha256: str,
) -> SconsActionTraceWriter:
    """Install the prototype callback into one SCons construction environment."""

    if env.get("PRINT_CMD_LINE_FUNC") is not None:
        raise SconsTraceError("another SCons command-line callback is already installed")
    original_spawn = env.get("SPAWN")
    if not callable(original_spawn):
        raise SconsTraceError("SCons construction environment lacks a callable SPAWN")
    writer = SconsActionTraceWriter(
        trace_path,
        invocation_nonce=invocation_nonce,
        image_role=image_role,
        release_spec_sha256=release_spec_sha256,
    )
    env["PRINT_CMD_LINE_FUNC"] = writer

    def traced_spawn(
        shell: object,
        escape: object,
        command: object,
        arguments: object,
        child_environment: object,
    ) -> int:
        return writer.run_spawn(
            original_spawn,
            shell,
            escape,
            command,
            arguments,
            child_environment,
        )

    env["SPAWN"] = traced_spawn
    return writer
