#!/usr/bin/env python3
"""Fail closed on production setup/loop known-project stack usage.

The input directory must contain the paired GCC ``.su`` and
``-fcallgraph-info=su`` ``.ci`` outputs produced with the exact production
Xtensa arguments.  External SDK/library calls consume the separately reserved
runtime margin and must be explicitly classified by the contract.  Every
known-project indirect target is resolved explicitly; an unknown edge,
dynamic frame, recursion cycle, or unclassified >1 KiB frame is an error.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
from typing import Iterable

_SCRIPT_DIRECTORY = Path(__file__).resolve().parent
if str(_SCRIPT_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIRECTORY))

import capture_production_stack_evidence as stack_capture  # noqa: E402
from ota_release_common import (  # noqa: E402
    canonical_json,
    role_compiled_translation_unit_set_sha256,
    role_project_owned_translation_unit_allowlist,
)

SCHEMA = "rangelink.production-stack-contract.v2"
REPORT_SCHEMA = "rangelink.production-stack-report.v2"
LARGE_FRAME_BYTES = 1024
# The compiled Arduino loop task stack. `sdkconfig.defaults` sets exactly this
# value, `production_build_contract.py` proves the emitted
# `getArduinoLoopTaskStackSize()` returns it, and every role contract must
# declare it. Raising it is a measured re-budget, not a relaxation: both 4096-byte
# runtime reserves and the 1024-byte reachable frame bound stay fixed, and the
# known-project ceiling is derived from this number rather than chosen.
TASK_STACK_BYTES = 16384
STARTUP_ROM_LINKER_SHA256 = (
    "0a5891603311f260fdf9732cea8e58b4aa6fb118b8b5732c44caf2068ad61ae8"
)
STARTUP_SOURCE_SHA256 = (
    "98447f9e3562015bce39337d4f15e35e739f40c1e63d97aec72b25d62de98a44"
)
_NODE_RE = re.compile(
    r'node:\s*\{\s*title:\s*"([^"\\]*(?:\\.[^"\\]*)*)"\s+'
    r'label:\s*"([^"\\]*(?:\\.[^"\\]*)*)"'
)
_QUOTED_GRAPH_VALUE = r'"([^"\\]*(?:\\.[^"\\]*)*)"'
_EDGE_RE = re.compile(
    r"edge:\s*\{\s*sourcename:\s*"
    + _QUOTED_GRAPH_VALUE
    + r"\s+targetname:\s*"
    + _QUOTED_GRAPH_VALUE
    + r"(?:\s+label:\s*"
    + _QUOTED_GRAPH_VALUE
    + r")?\s*\}"
)
_FRAME_RE = re.compile(r"(?:^|\\n)(\d+) bytes \(([^)]+)\)$")
_SU_NAME_RE = re.compile(r"^(.*?):(\d+):(\d+):(.*)$")
_ABI_CONSTRUCTION_VARIANT_RE = re.compile(r"([CD])([012])(?=E)")
_GLOBAL_CONSTRUCTOR_KEY_RE = re.compile(r"(?:^|:)_GLOBAL__sub_I_")
_SOURCE_TU_RE = re.compile(r"^(?:src|lib)/.+\.(?:c|cc|cpp|cxx)$")


class StackBudgetError(RuntimeError):
    """The evidence is incomplete, ambiguous, or exceeds policy."""


def _require_real_directory(path: Path, label: str) -> None:
    try:
        status = path.lstat()
    except OSError as exc:
        raise StackBudgetError(f"{label} does not exist: {exc}") from exc
    if not stat.S_ISDIR(status.st_mode) or stat.S_ISLNK(status.st_mode):
        raise StackBudgetError(f"{label} must be a real directory")


def _unescape(value: str) -> str:
    return value.replace(r"\n", "\n").replace(r'\"', '"').replace(
        r"\\", "\\"
    )


def _canonical_title(value: str, translation_unit: str) -> str:
    title = _unescape(value)
    match = re.match(r"^.*\.(?:c|cc|cpp|cxx|h|hpp):(.+)$", title)
    # GCC intentionally prefixes internal-linkage/anonymous symbols with the
    # source identity. Preserve that boundary using the manifest TU rather
    # than merging same-named statics from different object files.
    return f"{translation_unit}:{match.group(1)}" if match else title


def _normalized_name(value: str) -> str:
    result = value.strip()
    for prefix in ("virtual ", "static "):
        if result.startswith(prefix):
            result = result[len(prefix) :]
    return result


def _matches(patterns: Iterable[re.Pattern[str]], value: str) -> bool:
    return any(pattern.search(value) is not None for pattern in patterns)


def _node_identities(key: str, node: "Node") -> set[str]:
    return {
        key,
        node.name,
        *(f"{translation_unit}:{node.name}"
          for translation_unit in node.translation_units),
    }


def _matches_node(
    patterns: Iterable[re.Pattern[str]], key: str, node: "Node"
) -> bool:
    return any(
        pattern.search(identity) is not None
        for pattern in patterns
        for identity in _node_identities(key, node)
    )


def _frameless_origin(
    node: "Node", project_root: Path, key: str | None = None
) -> str:
    resolved_root = project_root.resolve(strict=True)
    project_owned = False
    verified_external = False
    if not node.labels and key is not None:
        # GCC records a `node:` entry only for the variant it actually emitted.
        # A C1/D1 alias reachable through edges therefore has no label at all,
        # so there is no location to classify.  Its canonical key still carries
        # the manifest translation unit assigned by _canonical_title, which is
        # the same project authority a `src/`/`lib/` label would give, and it is
        # what lets the C1/C2 alias resolution below find the framed definition.
        # A label-less node with no project translation unit stays "unknown".
        translation_unit, _ = _split_tu_mangled(key)
        if translation_unit is not None and translation_unit.startswith(
            ("src/", "lib/")
        ):
            return "project"
        # An externally linked C1/D1 alias carries no translation unit in its
        # key. Routing it to the ABI alias resolution is strictly stronger than
        # leaving it unclassified: that path must find exactly one framed C2/D2
        # definition whose ELF symbol sits at the same section, value and size,
        # or the walk fails closed with the alias error instead of this one.
        variant = _abi_construction_family(key)
        if variant is not None and variant[3] == 1:
            return "project"
    for label in node.labels:
        for line in label.splitlines()[1:]:
            location = line.strip()
            if not location or _FRAME_RE.search("\\n" + location):
                continue
            if location == "<built-in>":
                verified_external = True
                continue
            match = re.match(r"^(.*?):\d+:\d+$", location)
            path_value = match.group(1) if match is not None else location
            if path_value.startswith(("src/", "lib/")):
                project_owned = True
                continue
            candidate = Path(path_value)
            if not candidate.is_absolute() and "/" in path_value:
                # `-fmacro-prefix-map=<workspace>/firmware=.` renders vendor and
                # managed-component headers relatively, for example
                # `.deps/Makerfabs-ESP32-UWB-DW3000/.../dw3000_device_api.h`.
                # The project-owned TU authority is exactly `src/` plus `lib/`,
                # so such a location is the same evidence class the absolute
                # branch below already classifies as external. It still has to
                # match exactly one `externalLeafPatterns` rule and is bounded by
                # `externalRuntimeReserveBytes`; only a location with no usable
                # path at all stays "unknown".
                verified_external = True
                continue
            if candidate.is_absolute():
                try:
                    relative = candidate.resolve(strict=False).relative_to(
                        resolved_root
                    )
                    if relative.parts and relative.parts[0] in ("src", "lib"):
                        project_owned = True
                    else:
                        # Managed components and generated dependency headers
                        # may live under the PlatformIO project directory, but
                        # are outside the exact project-owned TU authority.
                        verified_external = True
                except ValueError:
                    verified_external = True
    if project_owned:
        return "project"
    return "external" if verified_external else "unknown"


def _split_tu_mangled(key: str) -> tuple[str | None, str]:
    if ":" not in key:
        return None, key
    prefix, suffix = key.rsplit(":", 1)
    return (prefix, suffix) if _SOURCE_TU_RE.fullmatch(prefix) else (None, key)


def _abi_construction_family(
    key: str,
) -> tuple[str | None, str, str, int, str] | None:
    """Return the C1/C2 or D1/D2 ABI family for one mangled node key.

    GCC callgraph edges may name a complete-object constructor (C1/D1) while
    the separately compiled definition is emitted as the base-object variant
    (C2/D2).  This normalization is intentionally limited to that ABI pair;
    ordinary frameless project declarations remain missing-definition errors.
    """

    translation_unit, mangled = _split_tu_mangled(key)
    if (
        not mangled.startswith("_Z")
        or "." in mangled
        or any(
            marker in mangled
            for marker in ("[clone", "thunk", "constprop", "isra")
        )
    ):
        return None
    matches = list(_ABI_CONSTRUCTION_VARIANT_RE.finditer(mangled))
    if len(matches) != 1:
        return None
    match = matches[0]
    variant = int(match.group(2))
    if variant not in (1, 2):
        return None
    family = mangled[: match.start(2)] + "*" + mangled[match.end(2) :]
    return translation_unit, family, match.group(1), variant, mangled


def _project_abi_alias_candidates(
    key: str,
    node: "Node",
    nodes: dict[str, "Node"],
    project_root: Path,
    object_symbols: dict[str, dict[str, tuple["ElfFunctionSymbol", ...]]] | None = None,
) -> set[str]:
    variant = _abi_construction_family(key)
    if variant is None or variant[3] != 1 or _frameless_origin(
        node, project_root, key
    ) != "project":
        return set()
    source_tu, family, kind, _, source_mangled = variant
    # A C1/D1 alias that GCC never emitted a `node:` record for has no signature
    # at all: `Node.name` then falls back to the key. Requiring a signature match
    # would reject every such alias. The remaining bindings stay exact — same
    # translation unit, same mangled ABI family and kind, variant 2, a framed
    # definition, and the ELF identity check below that proves both names denote
    # one emitted body at the same section, value and size.
    signature = _normalized_name(node.name) if node.names else None
    if signature is None and object_symbols is None:
        # Without the signature, the ELF identity check is the only remaining
        # proof, so it is mandatory rather than optional for this case.
        return set()
    candidates: set[str] = set()
    for candidate_key, candidate in nodes.items():
        candidate_variant = _abi_construction_family(candidate_key)
        if (
            candidate.frame is None
            or (
                signature is not None
                and _normalized_name(candidate.name) != signature
            )
            or candidate_variant is None
        ):
            continue
        candidate_tu, candidate_family, candidate_kind, candidate_number, candidate_mangled = candidate_variant
        if (
            candidate_family != family
            or candidate_kind != kind
            or candidate_number != 2
            or (source_tu is not None and candidate_tu != source_tu)
        ):
            continue
        if object_symbols is not None:
            framed_tus = candidate.framed_translation_units
            if len(framed_tus) != 1:
                continue
            definition_tu = next(iter(framed_tus))
            symbols = object_symbols.get(definition_tu, {})
            source_symbols = symbols.get(source_mangled, ())
            target_symbols = symbols.get(candidate_mangled, ())
            if len(source_symbols) != 1 or len(target_symbols) != 1:
                continue
            left, right = source_symbols[0], target_symbols[0]
            if (
                left.section_index != right.section_index
                or left.value != right.value
                or left.size != right.size
                or left.size <= 0
            ):
                continue
        candidates.add(candidate_key)
    return candidates


def _project_folded_body_candidates(
    key: str,
    node: "Node",
    nodes: dict[str, "Node"],
    project_root: Path,
    object_symbols: dict[str, dict[str, tuple["ElfFunctionSymbol", ...]]] | None = None,
) -> set[str]:
    """Resolve a project symbol GCC folded onto another function's exact body.

    `-fipa-icf` can emit one function as a plain global symbol inside a
    *different* function's `-ffunction-sections` `.text` section.  Measured on the
    Role-1 build, `OtaRescueReturnRecoveryProof`'s constructor and destructor are
    emitted that way inside `OtaRollbackProof`'s, so `-fstack-usage` and
    `-fcallgraph-info` carry no record for them at all while the ELF symbol table
    proves they are the same emitted body.

    Only that identity binds the alias: the same object, the same section index,
    the same value and the same non-zero size.  Sharing all four in one
    relocatable object means the two names denote the same bytes, so the framed
    node's frame is exactly this symbol's frame.  Anything weaker resolves
    nothing and the walk keeps failing closed.
    """

    if (
        object_symbols is None
        or _frameless_origin(node, project_root, key) != "project"
    ):
        return set()
    _, source_mangled = _split_tu_mangled(key)
    matches: set[str] = set()
    for translation_unit, symbols in object_symbols.items():
        source_symbols = symbols.get(source_mangled, ())
        if len(source_symbols) != 1:
            continue
        left = source_symbols[0]
        if left.size <= 0:
            continue
        for candidate_key, candidate in nodes.items():
            if (
                candidate.frame is None
                or candidate.kinds != {"static"}
                or translation_unit not in candidate.framed_translation_units
            ):
                continue
            candidate_mangled = candidate_key
            if candidate_key.startswith(translation_unit + ":"):
                candidate_mangled = candidate_key[len(translation_unit) + 1 :]
            target_symbols = symbols.get(candidate_mangled, ())
            if len(target_symbols) != 1:
                continue
            right = target_symbols[0]
            if (
                left.section_index == right.section_index
                and left.value == right.value
                and left.size == right.size
            ):
                matches.add(candidate_key)
    return matches


def _global_constructor_roots(nodes: dict[str, "Node"]) -> set[str]:
    # GCC prefixes these internal-linkage wrappers with their TU identity.  The
    # canonical key therefore remains per-TU even when labels are abbreviated.
    return {
        key
        for key, node in nodes.items()
        if node.frame is not None and _GLOBAL_CONSTRUCTOR_KEY_RE.search(key)
    }


def _constructor_source_locations(node: "Node") -> set[str]:
    output: set[str] = set()
    for label in node.labels:
        for line in label.splitlines()[1:]:
            match = re.search(
                r"((?:src|lib)/.+\.(?:c|cc|cpp|cxx):"
                r"[1-9][0-9]*:[1-9][0-9]*)$",
                line.strip(),
            )
            if match is not None:
                output.add(match.group(1))
    return output


def _canonical_stack_source_location(value: str) -> str | None:
    match = re.search(
        r"((?:src|lib)/.+\.(?:c|cc|cpp|cxx):"
        r"[1-9][0-9]*:[1-9][0-9]*)$",
        value,
    )
    return match.group(1) if match is not None else None


def _validate_global_constructor_parity(
    nodes: dict[str, "Node"],
    rows: list["StackUsageRow"],
    object_symbols: dict[str, dict[str, tuple["ElfFunctionSymbol", ...]]],
) -> None:
    roots = _global_constructor_roots(nodes)
    roots_by_tu: dict[str, dict[str, str]] = {}
    for key in roots:
        translation_unit, symbol = _split_tu_mangled(key)
        if (
            translation_unit is None
            or not symbol.startswith("_GLOBAL__sub_I_")
        ):
            raise StackBudgetError(
                f"global constructor root is not TU-qualified: {key}"
            )
        existing = roots_by_tu.setdefault(translation_unit, {})
        if symbol in existing:
            raise StackBudgetError(
                "callgraph repeats a TU-local global constructor symbol"
            )
        existing[symbol] = key
    for translation_unit, symbols in object_symbols.items():
        object_roots = {
            name
            for name, definitions in symbols.items()
            if name.startswith("_GLOBAL__sub_I_")
            and len(definitions) == 1
            and definitions[0].size > 0
        }
        malformed = {
            name
            for name, definitions in symbols.items()
            if name.startswith("_GLOBAL__sub_I_")
            and (len(definitions) != 1 or definitions[0].size <= 0)
        }
        if malformed:
            raise StackBudgetError(
                "object contains ambiguous global constructor symbols: "
                f"{translation_unit}:{sorted(malformed)}"
            )
        graph_roots = set(roots_by_tu.get(translation_unit, {}))
        if object_roots != graph_roots:
            raise StackBudgetError(
                "object/callgraph global constructor census differs: "
                f"{translation_unit}, object={sorted(object_roots)}, "
                f"callgraph={sorted(graph_roots)}"
            )
    extra_root_tus = set(roots_by_tu) - set(object_symbols)
    if extra_root_tus:
        raise StackBudgetError(
            "global constructor roots lack their exact object: "
            f"{sorted(extra_root_tus)}"
        )
    for translation_unit, roots_for_tu in roots_by_tu.items():
        for symbol, key in roots_for_tu.items():
            node = nodes[key]
            if node.kinds != {"static"} or len(node.frames) != 1:
                raise StackBudgetError(
                    f"global constructor has ambiguous callgraph frame: {key}"
                )
            locations = _constructor_source_locations(node)
            matches = [
                row
                for row in rows
                if row.translation_unit == translation_unit
                and _canonical_stack_source_location(row.source_location)
                in locations
                and row.frame == node.frame
                and row.kind == "static"
            ]
            if len(locations) != 1 or len(matches) != 1:
                raise StackBudgetError(
                    "global constructor .su/.ci parity differs: "
                    f"{translation_unit}:{symbol}, "
                    f"locations={sorted(locations)}, matches={len(matches)}"
                )


def _compile_patterns(
    values: object, field_name: str, *, allow_empty: bool = True
) -> list[re.Pattern[str]]:
    if not isinstance(values, list) or not all(
        isinstance(item, str) and item for item in values
    ) or (not allow_empty and not values):
        suffix = "" if allow_empty else " non-empty"
        raise StackBudgetError(f"{field_name} must be a{suffix} string list")
    try:
        return [re.compile(item) for item in values]
    except re.error as exc:
        raise StackBudgetError(f"invalid regex in {field_name}: {exc}") from exc


@dataclass
class Node:
    key: str
    names: set[str] = field(default_factory=set)
    labels: set[str] = field(default_factory=set)
    frames: list[int] = field(default_factory=list)
    kinds: set[str] = field(default_factory=set)
    translation_units: set[str] = field(default_factory=set)
    framed_translation_units: set[str] = field(default_factory=set)

    @property
    def name(self) -> str:
        if self.names:
            return sorted(self.names, key=lambda item: (len(item), item))[0]
        return self.key

    @property
    def frame(self) -> int | None:
        return max(self.frames) if self.frames else None


@dataclass(frozen=True)
class IndirectRule:
    caller: re.Pattern[str]
    targets: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class StackUsageRow:
    name: str
    frame: int
    kind: str
    source: str
    translation_unit: str
    source_location: str


@dataclass(frozen=True)
class ElfFunctionSymbol:
    section_index: int
    size: int
    value: int


@dataclass(frozen=True)
class CallgraphEdgeOccurrence:
    source: str
    target: str
    label: str
    translation_unit: str
    ordinal: int


@dataclass(frozen=True)
class XtensaControlTransfer:
    direct_target: str | None
    mnemonic: str
    offset: int
    register: str
    source_location: str | None


@dataclass(frozen=True)
class XtensaFunctionControlFlow:
    section_index: int
    size: int
    transfers: tuple[XtensaControlTransfer, ...]
    value: int


def _translation_unit(path: Path, evidence: Path) -> str:
    return path.relative_to(evidence).with_suffix("").as_posix()


def _parse_graph_details(
    paths: list[Path], evidence: Path
) -> tuple[
    dict[str, Node],
    dict[str, set[str]],
    list[CallgraphEdgeOccurrence],
]:
    nodes: dict[str, Node] = {}
    edges: dict[str, set[str]] = {}
    occurrences: list[CallgraphEdgeOccurrence] = []
    for path in paths:
        translation_unit = _translation_unit(path, evidence)
        text = path.read_text(encoding="utf-8", errors="strict")
        if "graph:" not in text:
            raise StackBudgetError(f"malformed callgraph: {path}")
        for raw_title, raw_label in _NODE_RE.findall(text):
            key = _canonical_title(raw_title, translation_unit)
            label = _unescape(raw_label)
            name = _normalized_name(label.splitlines()[0])
            node = nodes.setdefault(key, Node(key))
            node.names.add(name)
            node.labels.add(label)
            node.translation_units.add(translation_unit)
            frame = _FRAME_RE.search(raw_label)
            if frame is not None:
                node.frames.append(int(frame.group(1)))
                node.kinds.add(frame.group(2).strip())
                node.framed_translation_units.add(translation_unit)
        parsed_edge_count = 0
        for edge_match in _EDGE_RE.finditer(text):
            raw_source, raw_target, raw_label = edge_match.groups()
            source = _canonical_title(raw_source, translation_unit)
            target = _canonical_title(raw_target, translation_unit)
            edges.setdefault(source, set()).add(target)
            nodes.setdefault(source, Node(source)).translation_units.add(
                translation_unit
            )
            nodes.setdefault(target, Node(target)).translation_units.add(
                translation_unit
            )
            occurrences.append(
                CallgraphEdgeOccurrence(
                    source=source,
                    target=target,
                    label=_unescape(raw_label or ""),
                    translation_unit=translation_unit,
                    ordinal=len(occurrences),
                )
            )
            parsed_edge_count += 1
        # An unparsed edge would silently erase a call from the proof.  Count
        # the exact GCC record prefix independently and fail closed.
        if parsed_edge_count != len(re.findall(r"(?m)^edge:\s*\{", text)):
            raise StackBudgetError(f"unsupported callgraph edge syntax: {path}")
    if not nodes:
        raise StackBudgetError("callgraph evidence contains no nodes")
    return nodes, edges, occurrences


def _parse_graphs(
    paths: list[Path], evidence: Path
) -> tuple[dict[str, Node], dict[str, set[str]]]:
    nodes, edges, _ = _parse_graph_details(paths, evidence)
    return nodes, edges


def _callgraph_has_direct_sibling_indirect_pair(path: Path) -> bool:
    text = path.read_text(encoding="utf-8", errors="strict")
    raw = [
        (match.group(1), match.group(2), match.group(3) or "")
        for match in _EDGE_RE.finditer(text)
    ]
    return any(
        left[1] == "__indirect_call"
        and not left[2]
        and right[0] == left[0]
        and right[1] != "__indirect_call"
        and not right[2]
        for left, right in zip(raw, raw[1:])
    )


def _callgraph_has_indirect_edge(path: Path) -> bool:
    """Return whether one callgraph names any indirect placeholder edge.

    Every such object has to be disassembled: the emitted machine code is the
    only authority on whether a placeholder is backed by a real indirect
    transfer, and that decision is made per caller rather than per adjacent
    edge pair.
    """

    text = path.read_text(encoding="utf-8", errors="strict")
    return any(
        match.group(2) == "__indirect_call" for match in _EDGE_RE.finditer(text)
    )


def _parse_stack_usage(paths: list[Path], evidence: Path) -> list[StackUsageRow]:
    rows: list[StackUsageRow] = []
    for path in paths:
        translation_unit = _translation_unit(path, evidence)
        for number, line in enumerate(
            path.read_text(encoding="utf-8", errors="strict").splitlines(), 1
        ):
            columns = line.rsplit("\t", 2)
            if len(columns) != 3:
                raise StackBudgetError(f"malformed .su row {path}:{number}")
            match = _SU_NAME_RE.match(columns[0])
            if match is None:
                raise StackBudgetError(f"malformed .su identity {path}:{number}")
            try:
                frame = int(columns[1])
            except ValueError as exc:
                raise StackBudgetError(
                    f"invalid .su frame {path}:{number}"
                ) from exc
            rows.append(
                StackUsageRow(
                    _normalized_name(match.group(4)),
                    frame,
                    columns[2].strip(),
                    str(path),
                    translation_unit,
                    f"{match.group(1)}:{match.group(2)}:{match.group(3)}",
                )
            )
    if not rows:
        raise StackBudgetError("stack-usage evidence contains no rows")
    return rows


def _load_contract(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StackBudgetError(f"cannot read stack contract: {exc}") from exc
    expected_keys = {
        "entryPatterns",
        "constructorSafetyFloorBytes",
        "externalLeafPatterns",
        "externalRuntimeReserveBytes",
        "indirectTargets",
        "knownProjectCeilingBytes",
        "loopSafetyFloorBytes",
        "maxReachableFrameBytes",
        "projectTranslationUnitCount",
        "projectTranslationUnitSetSha256",
        "requiredFunctionPatterns",
        "role",
        "schema",
        "startupStackBytes",
        "startupRomLinkerSha256",
        "startupSourceSha256",
        "taskStackBytes",
        "unreachableLargeFramePatterns",
    }
    if (
        not isinstance(value, dict)
        or value.get("schema") != SCHEMA
        or set(value) != expected_keys
    ):
        raise StackBudgetError("unsupported stack contract schema")
    if not isinstance(value.get("role"), int) or value["role"] not in (1, 2, 3):
        raise StackBudgetError("stack contract role must be 1, 2, or 3")
    # The two runtime reserves and the compiled task stack are pinned absolutely;
    # the known-project ceiling is then whatever those three leave, never a
    # separately tunable number.  Pinning it by arithmetic rather than by a magic
    # upper bound is strictly stronger: a contract cannot buy known-project depth
    # by shrinking either reserve, and it cannot claim depth the compiled
    # `CONFIG_ARDUINO_LOOP_STACK_SIZE` does not provide.
    reserve = value.get("externalRuntimeReserveBytes")
    if reserve != 4096:
        raise StackBudgetError(
            "externalRuntimeReserveBytes must be exactly 4096"
        )
    task_stack = value.get("taskStackBytes")
    if task_stack != TASK_STACK_BYTES:
        raise StackBudgetError(
            f"taskStackBytes must be exactly {TASK_STACK_BYTES}"
        )
    if value.get("loopSafetyFloorBytes") != 4096:
        raise StackBudgetError("loopSafetyFloorBytes must be exactly 4096")
    ceiling = value.get("knownProjectCeilingBytes")
    expected_ceiling = task_stack - reserve - value["loopSafetyFloorBytes"]
    if not isinstance(ceiling, int) or ceiling <= 0:
        raise StackBudgetError(
            "knownProjectCeilingBytes must be a positive byte count"
        )
    if ceiling != expected_ceiling:
        raise StackBudgetError(
            "knownProjectCeilingBytes must be exactly taskStackBytes minus both "
            f"runtime reserves ({expected_ceiling}), got {ceiling}"
        )
    if value.get("startupStackBytes") != 11264:
        raise StackBudgetError("startupStackBytes must be exactly 11264")
    if value.get("constructorSafetyFloorBytes") != 4096:
        raise StackBudgetError(
            "constructorSafetyFloorBytes must be exactly 4096"
        )
    if value.get("startupRomLinkerSha256") != STARTUP_ROM_LINKER_SHA256:
        raise StackBudgetError("startup ROM linker authority digest differs")
    if value.get("startupSourceSha256") != STARTUP_SOURCE_SHA256:
        raise StackBudgetError("startup source authority digest differs")
    if value.get("maxReachableFrameBytes") != LARGE_FRAME_BYTES:
        raise StackBudgetError("maxReachableFrameBytes must be exactly 1024")
    count = value.get("projectTranslationUnitCount")
    digest = value.get("projectTranslationUnitSetSha256")
    expected_sources = tuple(
        role_project_owned_translation_unit_allowlist(int(value["role"]))
    )
    expected_digest = role_compiled_translation_unit_set_sha256(expected_sources)
    if count != len(expected_sources) or digest != expected_digest:
        raise StackBudgetError(
            "stack contract project translation-unit authority differs"
        )
    return value


def _indirect_rules(value: object) -> list[IndirectRule]:
    if not isinstance(value, list):
        raise StackBudgetError("indirectTargets must be a list")
    output: list[IndirectRule] = []
    for index, item in enumerate(value):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("callerPattern"), str)
            or not item.get("callerPattern")
        ):
            raise StackBudgetError(f"indirectTargets[{index}] is invalid")
        targets = _compile_patterns(
            item.get("targetPatterns"),
            f"indirectTargets[{index}].targetPatterns",
            allow_empty=False,
        )
        try:
            caller = re.compile(str(item["callerPattern"]))
        except re.error as exc:
            raise StackBudgetError(
                f"invalid indirect caller regex at index {index}: {exc}"
            ) from exc
        output.append(IndirectRule(caller, tuple(targets)))
    return output


_MANIFEST_KEYS = {
    "binding",
    "compiler",
    "compiledSdkconfigHeader",
    "executionTraceSha256",
    "executionTraceSize",
    "generatedSdkconfig",
    "objdump",
    "projectTranslationUnitCount",
    "projectTranslationUnitSetSha256",
    "role",
    "schema",
    "translationUnits",
}
_TRANSLATION_UNIT_KEYS = {
    "actionId",
    "callgraph",
    "callgraphSha256",
    "escapedArgumentsSha256",
    "object",
    "objectSha256",
    "originalArgvSha256",
    "replayArgvSha256",
    "responseFileSetSha256",
    "source",
    "sourceSha256",
    "spawnId",
    "stackUsage",
    "stackUsageSha256",
}
_COMPILER_KEYS = {"path", "sha256", "size", "versionSha256"}
_SDKCONFIG_KEYS = {"bytes", "sha256", "size"}
_COMPILED_SDKCONFIG_KEYS = {
    "bytes",
    "productionMainActionId",
    "sha256",
    "size",
}


def _digest(path: Path, maximum: int | None = None) -> tuple[str, int]:
    try:
        return stack_capture._sha256_file(path, maximum)
    except stack_capture.StackCaptureError as exc:
        raise StackBudgetError(str(exc)) from exc


def _validate_startup_authority(
    compiler: Path, contract: dict[str, object]
) -> None:
    packages = compiler.parent.parent.parent
    espidf = packages / "framework-espidf"
    linker = espidf / "components/esp_rom/esp32/ld/esp32.rom.ld"
    startup = espidf / "components/esp_system/startup.c"
    linker_digest, _ = _digest(linker, 4 * 1024 * 1024)
    startup_digest, _ = _digest(startup, 4 * 1024 * 1024)
    if (
        linker_digest != contract["startupRomLinkerSha256"]
        or startup_digest != contract["startupSourceSha256"]
    ):
        raise StackBudgetError("compiled ESP32 startup authority digest differs")
    try:
        linker_text = linker.read_text(encoding="utf-8", errors="strict")
        startup_text = startup.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError) as exc:
        raise StackBudgetError(f"cannot read startup authority: {exc}") from exc
    stack = re.findall(
        r"^PROVIDE \( __stack = (0x[0-9a-f]+) \);$",
        linker_text,
        re.MULTILINE,
    )
    sentry = re.findall(
        r"^PROVIDE \( _stack_sentry = (0x[0-9a-f]+) \);$",
        linker_text,
        re.MULTILINE,
    )
    if (
        len(stack) != 1
        or len(sentry) != 1
        or int(stack[0], 16) - int(sentry[0], 16)
        != contract["startupStackBytes"]
    ):
        raise StackBudgetError("ESP32 startup stack bounds differ")
    ctor_call = startup_text.find("do_global_ctors();")
    scheduler_start = startup_text.find("esp_startup_start_app();")
    if ctor_call < 0 or scheduler_start < 0 or ctor_call >= scheduler_start:
        raise StackBudgetError(
            "ESP32 startup constructor/scheduler ordering differs"
        )


def _elf_function_symbols(
    encoded: bytes, label: str
) -> dict[str, tuple[ElfFunctionSymbol, ...]]:
    """Decode the bounded ELF32 Xtensa symbol table without an external tool."""

    if len(encoded) < 52 or encoded[:7] != b"\x7fELF\x01\x01\x01":
        raise StackBudgetError(f"{label} is not little-endian ELF32")
    try:
        (
            _ident,
            elf_type,
            machine,
            version,
            _entry,
            _program_offset,
            section_offset,
            _flags,
            header_size,
            _program_entry_size,
            _program_count,
            section_entry_size,
            section_count,
            _section_names,
        ) = struct.unpack_from("<16sHHIIIIIHHHHHH", encoded, 0)
    except struct.error as exc:
        raise StackBudgetError(f"{label} has a truncated ELF header") from exc
    if (
        elf_type != 1
        or machine != 94
        or version != 1
        or header_size != 52
        or section_entry_size != 40
        or section_count < 4
        or section_count > 65535
        or section_offset < 52
        or section_offset + section_count * section_entry_size > len(encoded)
    ):
        raise StackBudgetError(f"{label} has an unsupported Xtensa object header")
    sections: list[tuple[int, ...]] = []
    for index in range(section_count):
        try:
            section = struct.unpack_from(
                "<IIIIIIIIII",
                encoded,
                section_offset + index * section_entry_size,
            )
        except struct.error as exc:
            raise StackBudgetError(f"{label} has a truncated section table") from exc
        offset, size = section[4], section[5]
        if offset > len(encoded) or size > len(encoded) - offset:
            raise StackBudgetError(f"{label} has an out-of-range section")
        sections.append(section)
    symbol_sections = [item for item in sections if item[1] == 2]
    if len(symbol_sections) != 1:
        raise StackBudgetError(f"{label} must contain one exact ELF symbol table")
    symbols = symbol_sections[0]
    symbol_offset, symbol_size = symbols[4], symbols[5]
    string_index, symbol_entry_size = symbols[6], symbols[9]
    if (
        string_index <= 0
        or string_index >= len(sections)
        or sections[string_index][1] != 3
        or symbol_entry_size != 16
        or symbol_size < 16
        or symbol_size % symbol_entry_size != 0
    ):
        raise StackBudgetError(f"{label} has an invalid ELF symbol table")
    strings = sections[string_index]
    string_table = encoded[strings[4] : strings[4] + strings[5]]
    if not string_table or string_table[0] != 0:
        raise StackBudgetError(f"{label} has an invalid ELF symbol string table")
    output: dict[str, list[ElfFunctionSymbol]] = {}
    for index in range(1, symbol_size // symbol_entry_size):
        try:
            name_offset, value, size, info, _other, section_index = struct.unpack_from(
                "<IIIBBH", encoded, symbol_offset + index * symbol_entry_size
            )
        except struct.error as exc:
            raise StackBudgetError(f"{label} has a truncated ELF symbol") from exc
        if info & 0x0F != 2:
            continue
        if (
            name_offset <= 0
            or name_offset >= len(string_table)
            or section_index <= 0
            or section_index >= len(sections)
        ):
            raise StackBudgetError(f"{label} has an invalid ELF function symbol")
        terminator = string_table.find(b"\0", name_offset)
        if terminator < 0:
            raise StackBudgetError(f"{label} has an unterminated ELF symbol name")
        try:
            name = string_table[name_offset:terminator].decode("ascii", "strict")
        except UnicodeError as exc:
            raise StackBudgetError(f"{label} has a non-ASCII ELF symbol name") from exc
        if not name or any(ord(character) < 0x21 for character in name):
            raise StackBudgetError(f"{label} has a malformed ELF symbol name")
        output.setdefault(name, []).append(
            ElfFunctionSymbol(section_index, size, value)
        )
    return {
        name: tuple(items)
        for name, items in output.items()
    }


def _elf_section_index(
    encoded: bytes, label: str
) -> dict[str, tuple[int, int]]:
    """Return exact ELF section-name to (index, flags) bindings."""

    if len(encoded) < 52 or encoded[:7] != b"\x7fELF\x01\x01\x01":
        raise StackBudgetError(f"{label} is not little-endian ELF32")
    try:
        header = struct.unpack_from("<16sHHIIIIIHHHHHH", encoded, 0)
    except struct.error as exc:
        raise StackBudgetError(f"{label} has a truncated ELF header") from exc
    section_offset = header[6]
    header_size = header[8]
    section_entry_size = header[11]
    section_count = header[12]
    section_name_index = header[13]
    if (
        header[1] != 1
        or header[2] != 94
        or header[3] != 1
        or header_size != 52
        or section_entry_size != 40
        or section_count < 4
        or section_count > 65535
        or section_name_index <= 0
        or section_name_index >= section_count
        or section_offset < 52
        or section_offset + section_count * 40 > len(encoded)
    ):
        raise StackBudgetError(f"{label} has an unsupported Xtensa object header")
    sections: list[tuple[int, ...]] = []
    for index in range(section_count):
        try:
            section = struct.unpack_from(
                "<IIIIIIIIII", encoded, section_offset + index * 40
            )
        except struct.error as exc:
            raise StackBudgetError(f"{label} has a truncated section table") from exc
        offset, size = section[4], section[5]
        if offset > len(encoded) or size > len(encoded) - offset:
            raise StackBudgetError(f"{label} has an out-of-range section")
        sections.append(section)
    section_names = sections[section_name_index]
    if section_names[1] != 3:
        raise StackBudgetError(f"{label} has an invalid section-name table")
    strings = encoded[
        section_names[4] : section_names[4] + section_names[5]
    ]
    if not strings or strings[0] != 0:
        raise StackBudgetError(f"{label} has an invalid section-name table")
    output: dict[str, tuple[int, int]] = {}
    ambiguous_non_executable: set[str] = set()
    for index, section in enumerate(sections):
        name_offset = section[0]
        if name_offset >= len(strings):
            raise StackBudgetError(f"{label} has an invalid section name")
        terminator = strings.find(b"\0", name_offset)
        if terminator < 0:
            raise StackBudgetError(f"{label} has an unterminated section name")
        try:
            name = strings[name_offset:terminator].decode("ascii", "strict")
        except UnicodeError as exc:
            raise StackBudgetError(f"{label} has a non-ASCII section name") from exc
        if name:
            if name in ambiguous_non_executable:
                if section[2] & 0x4:
                    raise StackBudgetError(
                        f"{label} repeats an executable ELF section name"
                    )
                continue
            if name in output:
                if output[name][1] & 0x4 or section[2] & 0x4:
                    raise StackBudgetError(
                        f"{label} repeats an executable ELF section name"
                    )
                del output[name]
                ambiguous_non_executable.add(name)
                continue
            output[name] = (index, section[2])
    return output


_OBJDUMP_MAX_BYTES = 128 * 1024 * 1024
_OBJDUMP_SECTION_RE = re.compile(r"^Disassembly of section ([^:]+):$")
_OBJDUMP_FUNCTION_RE = re.compile(r"^([0-9a-f]+) <([^>]+)>:$")
_OBJDUMP_INSTRUCTION_RE = re.compile(
    r"^\s*([0-9a-f]+):\s+([0-9a-f]{4,16})\s+"
    r"([A-Za-z][A-Za-z0-9_.]*)(?:\s+([^\t]*?))?(?:\t|$)"
)
_OBJDUMP_ASM_EXPAND_RE = re.compile(
    r"(?:^|\t|\s)([0-9a-f]+): R_XTENSA_ASM_EXPAND\s+(\S+)"
)
_XTENSA_INDIRECT_CONTROL_RE = re.compile(r"^(?:callx(?:0|4|8|12)|jx)$")
_XTENSA_REGISTER_RE = re.compile(r"^(a(?:[0-9]|1[0-5]))(?:,|$)")


def _run_xtensa_objdump(objdump: Path, object_path: Path) -> str:
    """Return bounded, locale-stable disassembly from the sealed tool."""

    process = subprocess.Popen(
        [str(objdump), "-drlw", str(object_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env={"LANG": "C", "LC_ALL": "C", "PATH": os.defpath},
    )
    assert process.stdout is not None
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = process.stdout.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > _OBJDUMP_MAX_BYTES:
                process.kill()
                process.wait()
                raise StackBudgetError("Xtensa objdump output exceeds its bound")
            chunks.append(chunk)
        status = process.wait()
    finally:
        process.stdout.close()
    if status != 0:
        raise StackBudgetError(f"Xtensa objdump failed with status {status}")
    try:
        return b"".join(chunks).decode("utf-8", "strict")
    except UnicodeError as exc:
        raise StackBudgetError("Xtensa objdump output is not UTF-8") from exc


def _machine_source_location(value: str) -> str | None:
    match = re.search(
        r"((?:lib/|src/(?!lib/|src/))[^:\n]+):([1-9][0-9]*)"
        r"(?:\s+\(discriminator [1-9][0-9]*\))?$",
        value.strip(),
    )
    if match is None:
        return None
    return f"{match.group(1)}:{match.group(2)}"


def _callgraph_source_location(value: str) -> str | None:
    match = re.search(
        r"((?:lib/|src/(?!lib/|src/))[^:\n]+):"
        r"([1-9][0-9]*):[1-9][0-9]*$",
        value.strip(),
    )
    if match is None:
        return None
    return f"{match.group(1)}:{match.group(2)}"


def _xtensa_object_control_flow(
    object_path: Path,
    encoded: bytes,
    objdump: Path,
    label: str,
) -> dict[tuple[int, int], XtensaFunctionControlFlow]:
    """Census every callx/jx in exact executable function sections.

    ESP32 long calls use ``l32r`` plus ``R_XTENSA_ASM_EXPAND`` followed by
    ``callx*``.  Those are statically bound despite the callx opcode.  Any
    other callx/jx remains a genuine indirect control transfer.
    """

    sections = _elf_section_index(encoded, label)
    text = _run_xtensa_objdump(objdump, object_path)
    current_section: tuple[int, int] | None = None
    current_function: tuple[int, str] | None = None
    current_source: str | None = None
    instructions: list[dict[str, object]] = []
    parsed: dict[tuple[int, int], list[dict[str, object]]] = {}

    def finish_function() -> None:
        nonlocal current_function, instructions
        if current_function is None or current_section is None:
            current_function = None
            instructions = []
            return
        section_index, flags = current_section
        if flags & 0x4:
            identity = (section_index, current_function[0])
            if identity in parsed:
                raise StackBudgetError(
                    f"{label} objdump repeats an executable function identity"
                )
            parsed[identity] = instructions
        current_function = None
        instructions = []

    for line in text.splitlines():
        section_match = _OBJDUMP_SECTION_RE.fullmatch(line)
        if section_match is not None:
            finish_function()
            binding = sections.get(section_match.group(1))
            if binding is None:
                raise StackBudgetError(
                    f"{label} objdump names an unknown ELF section"
                )
            current_section = binding
            current_source = None
            continue
        function_match = _OBJDUMP_FUNCTION_RE.fullmatch(line)
        if function_match is not None:
            finish_function()
            if current_section is None:
                raise StackBudgetError(
                    f"{label} objdump function lacks a section"
                )
            current_function = (
                int(function_match.group(1), 16),
                function_match.group(2),
            )
            current_source = None
            continue
        source_location = _machine_source_location(line)
        if source_location is not None:
            current_source = source_location
            continue
        instruction_match = _OBJDUMP_INSTRUCTION_RE.match(line)
        if instruction_match is not None and current_function is not None:
            encoded_instruction = instruction_match.group(2)
            record: dict[str, object] = {
                "address": int(instruction_match.group(1), 16),
                "length": len(encoded_instruction) // 2,
                "mnemonic": instruction_match.group(3),
                "operands": (instruction_match.group(4) or "").strip(),
                "relocations": [],
                "source": current_source,
            }
            for relocation in _OBJDUMP_ASM_EXPAND_RE.finditer(line):
                record["relocations"].append(
                    (int(relocation.group(1), 16), relocation.group(2))
                )
            instructions.append(record)
            continue
        relocation_match = _OBJDUMP_ASM_EXPAND_RE.search(line)
        if (
            relocation_match is not None
            and current_function is not None
            and instructions
        ):
            address = int(relocation_match.group(1), 16)
            if address != instructions[-1]["address"]:
                raise StackBudgetError(
                    f"{label} objdump relocation is detached from its instruction"
                )
            instructions[-1]["relocations"].append(
                (address, relocation_match.group(2))
            )
    finish_function()

    output: dict[tuple[int, int], XtensaFunctionControlFlow] = {}
    for identity, function_instructions in parsed.items():
        transfers: list[XtensaControlTransfer] = []
        for index, instruction in enumerate(function_instructions):
            mnemonic = str(instruction["mnemonic"])
            if _XTENSA_INDIRECT_CONTROL_RE.fullmatch(mnemonic) is None:
                continue
            register_match = _XTENSA_REGISTER_RE.match(
                str(instruction["operands"])
            )
            if register_match is None:
                raise StackBudgetError(
                    f"{label} has an unsupported Xtensa indirect operand"
                )
            register = register_match.group(1)
            direct_target: str | None = None
            if index > 0:
                previous = function_instructions[index - 1]
                previous_register = _XTENSA_REGISTER_RE.match(
                    str(previous["operands"])
                )
                relocations = [
                    target
                    for address, target in previous["relocations"]
                    if address == previous["address"]
                ]
                if (
                    previous["mnemonic"] == "l32r"
                    and previous_register is not None
                    and previous_register.group(1) == register
                    and previous["address"] + previous["length"]
                    == instruction["address"]
                    and len(relocations) == 1
                ):
                    direct_target = relocations[0]
            transfers.append(
                XtensaControlTransfer(
                    direct_target=direct_target,
                    mnemonic=mnemonic,
                    offset=int(instruction["address"]) - identity[1],
                    register=register,
                    source_location=(
                        str(instruction["source"])
                        if instruction["source"] is not None
                        else None
                    ),
                )
            )
        output[identity] = XtensaFunctionControlFlow(
            section_index=identity[0],
            size=0,
            transfers=tuple(transfers),
            value=identity[1],
        )
    return output


def _graph_direct_target(value: str, translation_unit: str) -> str:
    prefix = translation_unit + ":"
    return value[len(prefix) :] if value.startswith(prefix) else value


def _machine_direct_target(value: str) -> str:
    # Section-local calls can carry the executable section prefix while the
    # GCC callgraph names the contained ELF function.  Do not normalize
    # addends, suffixes, or any other relocation spelling.
    return value[len(".text.") :] if value.startswith(".text.") else value


# GCC spells IPA clones with `$` in `-fcallgraph-info` output and with `.` in
# the ELF symbol table.  Itanium ABI constructor/destructor variants C1/C2/C3
# and D1/D2 are aliases of one emitted body, and the callgraph can name one
# while the call site targets another.  D0 is the deleting destructor, a
# genuinely different function, so it is never folded.  Validated against the
# real Role-1 evidence: these foldings leave zero unexplained `callx8` across
# every project object.
_ALIAS_SUFFIXES = (("C2E", "C1E"), ("C3E", "C1E"), ("D2Ev", "D1Ev"))


def _canonical_symbol_alias(value: str) -> str:
    """Fold only spellings that name the same emitted function body."""

    folded = value.replace("$", ".")
    for variant, canonical in _ALIAS_SUFFIXES:
        if variant in folded:
            folded = folded.replace(variant, canonical)
    return folded


_THUNK_RE = re.compile(r"^_ZT(?:h|v\d+_)?n\d+_(.+)$")
# `-fcallgraph-info` names an adjustor thunk's body with an unnamed label.
_THUNK_BODY_RE = re.compile(r"^\*\.LTHUNK\d+$")


def _thunk_forwarding_target(value: str) -> str | None:
    """Return the single function a `_ZT*n<N>_` thunk forwards to."""

    match = _THUNK_RE.match(value)
    # Thunk mangling omits the leading `_Z` of the adjusted target name, and the
    # callgraph names the thunk body with an unnamed `*.LTHUNK<nn>` label.
    return _canonical_symbol_alias("_Z" + match.group(1)) if match else None


def _thunk_body_children(children: set[str]) -> set[str]:
    """Return the unnamed GCC thunk body labels among one node's children."""

    return {
        child
        for child in children
        if _THUNK_BODY_RE.fullmatch(_split_tu_mangled(child)[1]) is not None
    }


def _thunk_body_forwarding_key(
    key: str,
    node: "Node",
    bodies: set[str],
    nodes: dict[str, "Node"],
) -> str:
    """Resolve a GCC adjustor thunk's unnamed body to its ABI target.

    The thunk itself is a compiled function with its own frame, so it must stay
    on the measured path.  Its callgraph body label carries no frame and no
    location, and only the Itanium ABI thunk mangling names the function it
    forwards to.  That function has to be exactly one compiled framed definition
    of this project, or the walk fails closed.
    """

    translation_unit, symbol_name = _split_tu_mangled(key)
    forwarded = _thunk_forwarding_target(symbol_name)
    if forwarded is None or len(bodies) != 1:
        raise StackBudgetError(
            "unnamed thunk body has no exact ABI forwarding target: "
            f"{node.name}, bodies={sorted(bodies)}"
        )
    canonical = _canonical_symbol_alias(forwarded)
    matches = {
        candidate_key
        for candidate_key, candidate in nodes.items()
        if candidate.frame is not None
        and candidate.kinds == {"static"}
        and _canonical_symbol_alias(_split_tu_mangled(candidate_key)[1])
        == canonical
        and _split_tu_mangled(candidate_key)[0] in (None, translation_unit)
    }
    if len(matches) != 1:
        raise StackBudgetError(
            "thunk must forward to one exact framed definition: "
            f"{node.name}, matches={sorted(matches)}"
        )
    return next(iter(matches))


def _verify_direct_transfer_targets(
    *,
    caller_edges: list[CallgraphEdgeOccurrence],
    function: XtensaFunctionControlFlow,
    nodes: dict[str, Node],
    paired_right_ordinals: set[int],
    symbol_name: str,
    targets: set[str],
    translation_unit: str,
) -> tuple[list[dict[str, object]], set[int]]:
    """Bind selected direct graph targets to exact machine callx8 sites."""

    reports: list[dict[str, object]] = []
    proven_paired: set[int] = set()
    matched_machine_offsets: set[int] = set()
    for target in sorted(targets):
        canonical_target = _canonical_symbol_alias(target)
        graph_direct = [
            occurrence
            for occurrence in caller_edges
            if occurrence.target != "__indirect_call"
            and _canonical_symbol_alias(
                _graph_direct_target(occurrence.target, translation_unit)
            )
            == canonical_target
        ]
        paired_direct = [
            occurrence
            for occurrence in graph_direct
            if occurrence.ordinal in paired_right_ordinals
        ]
        if not paired_direct:
            raise StackBudgetError(
                "direct-sibling target lost its paired graph occurrence: "
                f"{translation_unit}:{symbol_name}:{target}"
            )
        unlabeled_direct = [
            occurrence for occurrence in graph_direct if not occurrence.label
        ]
        if any(
            occurrence.ordinal not in paired_right_ordinals
            for occurrence in unlabeled_direct
        ):
            raise StackBudgetError(
                "unlabeled direct sibling is not exactly paired: "
                f"{translation_unit}:{symbol_name}:{target}"
            )
        for occurrence in unlabeled_direct:
            direct_node = nodes.get(occurrence.target)
            if direct_node is None or not any(
                "\n<built-in>" in label for label in direct_node.labels
            ):
                raise StackBudgetError(
                    "unlabeled direct sibling lacks GCC builtin identity: "
                    f"{translation_unit}:{symbol_name}:{target}"
                )

        direct_machine = [
            transfer
            for transfer in function.transfers
            if transfer.direct_target is not None
            and _canonical_symbol_alias(
                _machine_direct_target(transfer.direct_target)
            )
            == canonical_target
        ]
        if any(
            transfer.mnemonic != "callx8" for transfer in direct_machine
        ):
            raise StackBudgetError(
                "direct-sibling proof requires exact Xtensa callx8: "
                f"{translation_unit}:{symbol_name}:{target}"
            )
        labeled_locations = Counter(
            _callgraph_source_location(occurrence.label)
            for occurrence in graph_direct
            if occurrence.label
        )
        machine_locations = Counter(
            transfer.source_location for transfer in direct_machine
        )
        if (
            None in labeled_locations
            or None in machine_locations
            or any(
                machine_locations[location] < count
                for location, count in labeled_locations.items()
            )
        ):
            raise StackBudgetError(
                "direct-sibling labeled source census differs: "
                f"{translation_unit}:{symbol_name}:{target}"
            )
        remaining_machine = machine_locations.copy()
        remaining_machine.subtract(labeled_locations)
        remaining_machine = +remaining_machine
        # Only an unaccounted machine call is fatal.  GCC records one callgraph
        # edge per `__builtin_*` call created during gimplification, while RTL
        # expansion may legally emit an inline sequence instead of a libcall for
        # some of them.  Measured on the Role-1 build,
        # `RegistrationRegistry::submitRequest` carries 17 unlabeled `memset`
        # edges — 14 from the `RegistryResult result = {}` inlined out of
        # `resultFor` plus one at the caller's own zero-init — against 15
        # `callx8` sites, because two zero-inits were expanded inline.  A surplus
        # graph edge only over-counts the frame budget, so it stays conservative,
        # and the machine coverage check after this loop closes the direction
        # that could hide a call.
        if sum(remaining_machine.values()) > len(unlabeled_direct):
            raise StackBudgetError(
                "direct-sibling graph/machine call census differs: "
                f"{translation_unit}:{symbol_name}:{target}, "
                f"unlabeled={len(unlabeled_direct)}, "
                f"machine={sum(remaining_machine.values())}"
            )
        proven_paired.update(
            occurrence.ordinal for occurrence in paired_direct
        )
        matched_machine_offsets.update(
            transfer.offset for transfer in direct_machine
        )
        reports.append(
            {
                "callCount": len(direct_machine),
                "machineCallOffsets": [
                    transfer.offset for transfer in direct_machine
                ],
                "pairedArtifactCount": len(paired_direct),
                "target": target,
            }
        )

    # Complement of the per-target census.  Accepting a graph surplus above must
    # not let a statically bound long call to a target the callgraph never
    # mentions vanish from the proof — for example a `memcpy` long call while the
    # graph claims only `memset`.  Every statically bound `callx8` must therefore
    # name a target this caller actually has a graph edge to.  `-mlongcalls`
    # makes `callx8` the ordinary long-call form as well, so the requirement is
    # graph-edge existence rather than membership of the paired subset.
    graph_targets = {
        _canonical_symbol_alias(
            _graph_direct_target(occurrence.target, translation_unit)
        )
        for occurrence in caller_edges
        if occurrence.target != "__indirect_call"
    }
    forwarded = _thunk_forwarding_target(_canonical_symbol_alias(symbol_name))
    if forwarded is not None:
        graph_targets.add(forwarded)
    unmatched = sorted(
        {
            _canonical_symbol_alias(
                _machine_direct_target(transfer.direct_target)
            )
            for transfer in function.transfers
            if transfer.direct_target is not None
            and transfer.mnemonic == "callx8"
            and transfer.offset not in matched_machine_offsets
            and _canonical_symbol_alias(
                _machine_direct_target(transfer.direct_target)
            )
            not in graph_targets
        }
    )
    if unmatched:
        raise StackBudgetError(
            "machine direct sibling has no graph occurrence: "
            f"{translation_unit}:{symbol_name}, unmatched={unmatched}"
        )
    return reports, proven_paired


def _verified_graphs(
    paths: list[Path],
    evidence: Path,
    object_symbols: dict[str, dict[str, tuple[ElfFunctionSymbol, ...]]],
    object_control_flow: dict[
        str, dict[tuple[int, int], XtensaFunctionControlFlow]
    ],
) -> tuple[
    dict[str, Node],
    dict[str, set[str]],
    list[dict[str, object]],
]:
    """Remove only machine-proven GCC direct-sibling indirect artifacts.

    GCC's Xtensa callgraph output can emit an unlabeled ``__indirect_call``
    edge immediately before an unlabeled builtin direct edge.  The placeholder
    is erased only when the exact object proves a one-to-one
    ``l32r``/``R_XTENSA_ASM_EXPAND``/``callx8`` transfer to that sibling after
    every source-labeled direct occurrence has consumed its own machine site.
    Genuine indirect transfers remain in the graph and must still be covered
    by the contract.
    """

    nodes, edges, occurrences = _parse_graph_details(paths, evidence)
    groups: dict[tuple[str, str], list[CallgraphEdgeOccurrence]] = {}
    for occurrence in occurrences:
        groups.setdefault(
            (occurrence.translation_unit, occurrence.source), []
        ).append(occurrence)
    # `right.label` must stay empty here.  `-mlongcalls` makes GCC emit every
    # call as `l32r` + `callx8`, so a labeled direct edge sitting behind an
    # `__indirect_call` placeholder is indistinguishable, by adjacency alone, from
    # a genuine indirect call that happens to precede an ordinary call.  Erasing
    # the placeholder in that case would launder a real indirect call, which
    # test_forged_indirect_before_labeled_memset_is_rejected and
    # test_labeled_external_sibling_is_not_an_artifact both pin down.  Surplus
    # placeholders that this pairing leaves behind are handled by the census
    # comparisons below, which are bounded by the machine code rather than by
    # graph labels.
    structurally_paired = {
        left.ordinal: right
        for left, right in zip(occurrences, occurrences[1:])
        if left.translation_unit == right.translation_unit
        and left.source == right.source
        and left.target == "__indirect_call"
        and not left.label
        and right.target != "__indirect_call"
        and not right.label
    }

    proven_artifact_ordinals: set[int] = set()
    reports: list[dict[str, object]] = []
    for (translation_unit, caller), caller_edges in sorted(groups.items()):
        candidate_pairs = {
            item.ordinal: structurally_paired[item.ordinal]
            for item in caller_edges
            if item.ordinal in structurally_paired
        }
        if not candidate_pairs:
            continue
        node = nodes.get(caller)
        if (
            node is None
            or node.frame is None
            or translation_unit not in node.framed_translation_units
        ):
            raise StackBudgetError(
                "direct-sibling indirect candidate lacks one framed project caller: "
                f"{translation_unit}:{caller}"
            )
        _, symbol_name = _split_tu_mangled(caller)
        if caller.startswith(translation_unit + ":"):
            symbol_name = caller[len(translation_unit) + 1 :]
        definitions = object_symbols.get(translation_unit, {}).get(
            symbol_name, ()
        )
        if len(definitions) != 1 or definitions[0].size <= 0:
            raise StackBudgetError(
                "direct-sibling indirect caller lacks one exact ELF function: "
                f"{translation_unit}:{symbol_name}"
            )
        definition = definitions[0]
        function = object_control_flow.get(translation_unit, {}).get(
            (definition.section_index, definition.value)
        )
        if function is None:
            raise StackBudgetError(
                "direct-sibling indirect caller lacks exact Xtensa disassembly: "
                f"{translation_unit}:{symbol_name}"
            )
        if any(
            transfer.offset < 0 or transfer.offset >= definition.size
            for transfer in function.transfers
        ):
            raise StackBudgetError(
                "Xtensa control transfer escapes its exact ELF function range: "
                f"{translation_unit}:{symbol_name}"
            )

        paired_right_ordinals = {
            right.ordinal for right in candidate_pairs.values()
        }
        if len(paired_right_ordinals) != len(candidate_pairs):
            raise StackBudgetError(
                "direct-sibling indirect pair ordinals are ambiguous: "
                f"{translation_unit}:{symbol_name}"
            )

        target_reports, proven_direct_ordinals = (
            _verify_direct_transfer_targets(
                caller_edges=caller_edges,
                function=function,
                nodes=nodes,
                paired_right_ordinals=paired_right_ordinals,
                symbol_name=symbol_name,
                targets={
                    _graph_direct_target(right.target, translation_unit)
                    for right in candidate_pairs.values()
                },
                translation_unit=translation_unit,
            )
        )

        if proven_direct_ordinals != paired_right_ordinals:
            raise StackBudgetError(
                "direct-sibling graph targets were not proven one-to-one: "
                f"{translation_unit}:{symbol_name}"
            )
        unresolved_machine = [
            transfer
            for transfer in function.transfers
            if transfer.direct_target is None
        ]
        indirect_edges = [
            occurrence
            for occurrence in caller_edges
            if occurrence.target == "__indirect_call"
        ]
        remaining_edges = [
            occurrence
            for occurrence in indirect_edges
            if occurrence.ordinal not in candidate_pairs
        ]
        # The callgraph is a conservative superset of the emitted transfers: it
        # lists every call present after gimplification, while later passes may
        # devirtualize, inline, or expand some away.  Only the direction that can
        # hide a transfer is fatal — a machine indirect call with no remaining
        # graph edge would escape the resolution-rule analysis entirely, while a
        # surplus graph edge merely subjects one more edge to it.  Measured on the
        # Role-1 build, four callers keep such a surplus, for example
        # `AtomicMigrationAuthorityStore::commitWithWorkingSet` with 6 remaining
        # graph edges against 2 machine indirect calls.
        if len(unresolved_machine) > len(remaining_edges):
            raise StackBudgetError(
                "direct-sibling genuine-call census differs: "
                f"{translation_unit}:{symbol_name}, graph={len(remaining_edges)}, "
                f"machine={len(unresolved_machine)}"
            )
        graph_locations = Counter(
            _callgraph_source_location(item.label) for item in remaining_edges
        )
        machine_locations = Counter(
            item.source_location for item in unresolved_machine
        )
        # A machine indirect call without a source location cannot be bound to
        # any graph edge, so it stays fatal.  An unlocatable *graph* edge can
        # never cover a real machine location, and every machine location must
        # still be covered.
        if None in machine_locations or any(
            graph_locations[location] < count
            for location, count in machine_locations.items()
        ):
            raise StackBudgetError(
                "direct-sibling genuine-call source census differs: "
                f"{translation_unit}:{symbol_name}"
            )
        proven_artifact_ordinals.update(candidate_pairs)
        reports.append(
            {
                "artifactCount": len(candidate_pairs),
                "caller": node.name,
                "callerKey": caller,
                "directSiblingCallCount": sum(
                    int(report["callCount"]) for report in target_reports
                ),
                "directSiblingTargets": target_reports,
                "machineCallOffsets": sorted(
                    offset
                    for report in target_reports
                    for offset in report["machineCallOffsets"]
                ),
                "machineIndirectAbsent": False,
                "remainingGenuineIndirectCount": len(remaining_edges),
                "translationUnit": translation_unit,
            }
        )

    # Second, machine-bounded pass.  The pairing above consumes only placeholders
    # that sit next to a proven builtin sibling.  GCC also records placeholders
    # that no emitted transfer backs at all - a devirtualized or expanded call
    # from the gimplification-time callgraph.  When the caller's exact ELF
    # function contains no control transfer that lacks a static binding, the
    # object proves there is no indirect transfer to bound, so the placeholder
    # carries no stack authority.  Anything that cannot be proven from the object
    # (no framed body in this unit, no single ELF symbol, no disassembly, or a
    # transfer outside the symbol's range) keeps its placeholder and still needs
    # a contract rule.
    machine_absent_ordinals: set[int] = set()
    for (translation_unit, caller), caller_edges in sorted(groups.items()):
        unproven = [
            occurrence
            for occurrence in caller_edges
            if occurrence.target == "__indirect_call"
            and occurrence.ordinal not in proven_artifact_ordinals
        ]
        if not unproven:
            continue
        node = nodes.get(caller)
        if (
            node is None
            or node.frame is None
            or translation_unit not in node.framed_translation_units
        ):
            continue
        _, symbol_name = _split_tu_mangled(caller)
        if caller.startswith(translation_unit + ":"):
            symbol_name = caller[len(translation_unit) + 1 :]
        definitions = object_symbols.get(translation_unit, {}).get(
            symbol_name, ()
        )
        if len(definitions) != 1 or definitions[0].size <= 0:
            continue
        definition = definitions[0]
        function = object_control_flow.get(translation_unit, {}).get(
            (definition.section_index, definition.value)
        )
        if function is None:
            continue
        if any(
            transfer.offset < 0 or transfer.offset >= definition.size
            for transfer in function.transfers
        ):
            continue
        if any(
            transfer.direct_target is None for transfer in function.transfers
        ):
            continue
        machine_absent_ordinals.update(item.ordinal for item in unproven)
        reports.append(
            {
                "artifactCount": len(unproven),
                "caller": node.name,
                "callerKey": caller,
                "directSiblingCallCount": 0,
                "directSiblingTargets": [],
                "machineCallOffsets": [],
                "machineIndirectAbsent": True,
                "remainingGenuineIndirectCount": 0,
                "translationUnit": translation_unit,
            }
        )

    indirect_by_source: dict[str, set[int]] = {}
    for occurrence in occurrences:
        if occurrence.target == "__indirect_call":
            indirect_by_source.setdefault(occurrence.source, set()).add(
                occurrence.ordinal
            )
    proven_absent_ordinals = proven_artifact_ordinals | machine_absent_ordinals
    for caller, ordinals in indirect_by_source.items():
        if ordinals and ordinals <= proven_absent_ordinals:
            edges.get(caller, set()).discard("__indirect_call")
    return nodes, edges, reports


def _relative_manifest_file(value: object, suffix: str, label: str) -> Path:
    if not isinstance(value, str) or not value or "\\" in value:
        raise StackBudgetError(f"{label} is not a canonical relative path")
    path = Path(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise StackBudgetError(f"{label} is not a canonical relative path")
    if path.suffix != suffix or path.as_posix() != value:
        raise StackBudgetError(f"{label} has the wrong suffix")
    return path


def _read_manifest(evidence: Path) -> dict[str, object]:
    path = evidence / "stack-evidence.json"
    try:
        encoded = path.read_bytes()
        value = json.loads(encoded)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise StackBudgetError(f"cannot read stack evidence manifest: {exc}") from exc
    if (
        not isinstance(value, dict)
        or set(value) != _MANIFEST_KEYS
        or value.get("schema") != stack_capture.SCHEMA
        or canonical_json(value) != encoded
    ):
        raise StackBudgetError("stack evidence manifest schema/canonical form differs")
    return value


def _verify_evidence(
    evidence: Path,
    contract: dict[str, object],
    *,
    project_root: Path,
    execution_trace: Path,
    source_manifest: Path,
    toolchain_manifest: Path,
    build_context: Path,
    release_spec: Path,
    generated_sdkconfig: Path,
) -> tuple[
    list[Path],
    list[Path],
    dict[str, object],
    dict[str, dict[str, tuple[ElfFunctionSymbol, ...]]],
    dict[str, dict[tuple[int, int], XtensaFunctionControlFlow]],
]:
    manifest = _read_manifest(evidence)
    role = int(contract["role"])
    if manifest.get("role") != role:
        raise StackBudgetError("stack evidence role differs from its contract")
    expected_sources = tuple(role_project_owned_translation_unit_allowlist(role))
    expected_source_digest = role_compiled_translation_unit_set_sha256(expected_sources)
    if (
        manifest.get("projectTranslationUnitCount") != len(expected_sources)
        or manifest.get("projectTranslationUnitSetSha256") != expected_source_digest
    ):
        raise StackBudgetError("stack evidence translation-unit authority differs")
    try:
        snapshot = stack_capture.load_trace_compiler_actions(
            execution_trace, project_root, role
        )
    except stack_capture.StackCaptureError as exc:
        raise StackBudgetError(str(exc)) from exc
    if (
        manifest.get("executionTraceSha256") != snapshot.sha256
        or manifest.get("executionTraceSize") != snapshot.size
    ):
        raise StackBudgetError("stack evidence is stale for this SCons trace")
    binding = manifest.get("binding")
    if not isinstance(binding, dict) or binding != snapshot.actions[0].binding:
        raise StackBudgetError("stack evidence build binding differs")
    for field, path in (
        ("sourceManifestSha256", source_manifest),
        ("toolchainManifestSha256", toolchain_manifest),
        ("buildContextSha256", build_context),
        ("releaseSpecSha256", release_spec),
    ):
        observed, _ = _digest(path)
        if binding.get(field) != observed:
            raise StackBudgetError(f"stack evidence {field} differs")

    compiler = manifest.get("compiler")
    if not isinstance(compiler, dict) or set(compiler) != _COMPILER_KEYS:
        raise StackBudgetError("stack evidence compiler identity is invalid")
    try:
        observed_compiler = stack_capture._compiler_identity(
            snapshot.actions[0].compiler
        )
    except stack_capture.StackCaptureError as exc:
        raise StackBudgetError(str(exc)) from exc
    if compiler != observed_compiler:
        raise StackBudgetError("stack evidence compiler identity is stale")
    objdump = manifest.get("objdump")
    if not isinstance(objdump, dict) or set(objdump) != _COMPILER_KEYS:
        raise StackBudgetError("stack evidence objdump identity is invalid")
    try:
        observed_objdump = stack_capture._objdump_identity(
            snapshot.actions[0].compiler
        )
    except stack_capture.StackCaptureError as exc:
        raise StackBudgetError(str(exc)) from exc
    if objdump != observed_objdump:
        raise StackBudgetError("stack evidence objdump identity is stale")
    objdump_path = Path(str(objdump["path"]))
    _validate_startup_authority(snapshot.actions[0].compiler, contract)
    sdkconfig = manifest.get("generatedSdkconfig")
    if not isinstance(sdkconfig, dict) or set(sdkconfig) != _SDKCONFIG_KEYS:
        raise StackBudgetError("stack evidence generated sdkconfig binding is invalid")
    try:
        observed_sdkconfig = stack_capture._loop_task_stack_config(
            generated_sdkconfig
        )
    except stack_capture.StackCaptureError as exc:
        raise StackBudgetError(str(exc)) from exc
    if sdkconfig != observed_sdkconfig:
        raise StackBudgetError("stack evidence generated sdkconfig is stale")
    if sdkconfig.get("bytes") != contract.get("taskStackBytes"):
        raise StackBudgetError("stack evidence task stack differs from its contract")
    compiled_sdkconfig = manifest.get("compiledSdkconfigHeader")
    if (
        not isinstance(compiled_sdkconfig, dict)
        or set(compiled_sdkconfig) != _COMPILED_SDKCONFIG_KEYS
    ):
        raise StackBudgetError(
            "stack evidence compiled sdkconfig binding is invalid"
        )
    try:
        compiled_header, main_action_id = (
            stack_capture._compiled_sdkconfig_header(snapshot)
        )
        observed_compiled_sdkconfig = stack_capture._loop_task_stack_config(
            compiled_header, compiled_header=True
        )
    except stack_capture.StackCaptureError as exc:
        raise StackBudgetError(str(exc)) from exc
    expected_compiled_sdkconfig = {
        **observed_compiled_sdkconfig,
        "productionMainActionId": main_action_id,
    }
    if compiled_sdkconfig != expected_compiled_sdkconfig:
        raise StackBudgetError(
            "stack evidence compiled sdkconfig header is stale"
        )
    if (
        compiled_sdkconfig.get("bytes") != sdkconfig.get("bytes")
        or compiled_sdkconfig.get("bytes") != contract.get("taskStackBytes")
    ):
        raise StackBudgetError(
            "compiled Arduino loop task stack differs from its contract"
        )

    raw_records = manifest.get("translationUnits")
    if not isinstance(raw_records, list) or len(raw_records) != len(expected_sources):
        raise StackBudgetError("stack evidence translation-unit records differ")
    actions = {action.relative_source: action for action in snapshot.actions}
    graph_paths: list[Path] = []
    usage_paths: list[Path] = []
    object_symbols: dict[
        str, dict[str, tuple[ElfFunctionSymbol, ...]]
    ] = {}
    object_control_flow: dict[
        str, dict[tuple[int, int], XtensaFunctionControlFlow]
    ] = {}
    expected_files = {Path("stack-evidence.json")}
    seen_sources: set[str] = set()
    for index, raw in enumerate(raw_records):
        if not isinstance(raw, dict) or set(raw) != _TRANSLATION_UNIT_KEYS:
            raise StackBudgetError(
                f"stack evidence translationUnits[{index}] schema differs"
            )
        source_value = raw.get("source")
        if not isinstance(source_value, str) or source_value not in actions:
            raise StackBudgetError("stack evidence source is outside trace authority")
        if source_value in seen_sources:
            raise StackBudgetError("stack evidence repeats a translation unit")
        seen_sources.add(source_value)
        action = actions[source_value]
        expected_object = Path(f"{source_value}.o")
        expected_usage = Path(f"{source_value}.su")
        expected_graph = Path(f"{source_value}.ci")
        object_relative = _relative_manifest_file(raw.get("object"), ".o", "object")
        usage_relative = _relative_manifest_file(
            raw.get("stackUsage"), ".su", "stack usage"
        )
        graph_relative = _relative_manifest_file(
            raw.get("callgraph"), ".ci", "callgraph"
        )
        if (
            object_relative != expected_object
            or usage_relative != expected_usage
            or graph_relative != expected_graph
        ):
            raise StackBudgetError("stack evidence output/source identity differs")
        object_path = evidence / object_relative
        usage_path = evidence / usage_relative
        graph_path = evidence / graph_relative
        object_sha256, _ = _digest(object_path)
        usage_sha256, _ = _digest(usage_path)
        graph_sha256, _ = _digest(graph_path)
        if (
            raw.get("objectSha256") != object_sha256
            or raw.get("stackUsageSha256") != usage_sha256
            or raw.get("callgraphSha256") != graph_sha256
        ):
            raise StackBudgetError("stack evidence artifact digest differs")
        try:
            object_bytes = object_path.read_bytes()
        except OSError as exc:
            raise StackBudgetError(
                f"cannot read stack evidence object: {exc}"
            ) from exc
        if (
            len(object_bytes) > stack_capture.COMPILER_MAX_BYTES
            or hashlib.sha256(object_bytes).hexdigest() != object_sha256
        ):
            raise StackBudgetError("stack evidence object changed while reading")
        object_symbols[source_value] = _elf_function_symbols(
            object_bytes, source_value
        )
        if _callgraph_has_indirect_edge(graph_path):
            object_control_flow[source_value] = _xtensa_object_control_flow(
                object_path,
                object_bytes,
                objdump_path,
                source_value,
            )
        source_sha256, _ = _digest(action.source, stack_capture.SOURCE_MAX_BYTES)
        if raw.get("sourceSha256") != source_sha256 or source_sha256 != action.source_sha256:
            raise StackBudgetError("stack evidence source digest is stale")
        replay = stack_capture.replay_arguments(
            action.expanded_arguments,
            action.source,
            object_path,
            role,
            cwd=action.cwd,
        )
        if (
            raw.get("actionId") != action.action_id
            or raw.get("spawnId") != action.spawn_id
            or raw.get("escapedArgumentsSha256")
            != action.escaped_arguments_sha256
            or raw.get("responseFileSetSha256")
            != action.response_file_set_sha256
            or raw.get("originalArgvSha256")
            != stack_capture._digest_text_list(action.expanded_arguments)
            or raw.get("replayArgvSha256")
            != stack_capture._digest_text_list(replay)
        ):
            raise StackBudgetError("stack evidence action/argv binding differs")
        expected_files.update((object_relative, usage_relative, graph_relative))
        graph_paths.append(graph_path)
        usage_paths.append(usage_path)
    if seen_sources != set(expected_sources):
        raise StackBudgetError("stack evidence source allowlist differs")

    actual_files: set[Path] = set()
    for root, directories, files in os.walk(evidence, followlinks=False):
        root_path = Path(root)
        for name in directories:
            if (root_path / name).is_symlink():
                raise StackBudgetError("stack evidence contains a symlink directory")
        for name in files:
            path = root_path / name
            if path.is_symlink() or not path.is_file():
                raise StackBudgetError("stack evidence contains a non-regular file")
            actual_files.add(path.relative_to(evidence))
    if actual_files != expected_files:
        raise StackBudgetError("stack evidence file allowlist differs")
    return (
        sorted(graph_paths),
        sorted(usage_paths),
        manifest,
        object_symbols,
        object_control_flow,
    )


class StackAnalyzer:
    def __init__(
        self,
        nodes: dict[str, Node],
        edges: dict[str, set[str]],
        entries: list[re.Pattern[str]],
        external: list[re.Pattern[str]],
        indirect: list[IndirectRule],
        project_root: Path,
        object_symbols: dict[
            str, dict[str, tuple[ElfFunctionSymbol, ...]]
        ],
    ) -> None:
        self.nodes = nodes
        self.edges = edges
        self.entries = entries
        self.external = external
        self.indirect = indirect
        self.project_root = project_root.resolve(strict=True)
        self.object_symbols = object_symbols
        self.reachable: set[str] = set()
        self.memo: dict[str, tuple[int, list[str]]] = {}
        self.indirect_rule_callers: dict[int, set[str]] = {}
        self.external_rule_nodes: dict[int, set[str]] = {}
        self.abi_aliases: dict[str, str] = {}

    def _display(self, key: str) -> str:
        return self.nodes[key].name if key in self.nodes else key

    def _resolve_indirect(self, caller: str) -> set[str]:
        caller_node = self.nodes[caller]
        caller_name = caller_node.name
        caller_identities = _node_identities(caller, caller_node)
        rules = [
            (index, rule)
            for index, rule in enumerate(self.indirect)
            if any(rule.caller.search(identity) for identity in caller_identities)
        ]
        if len(rules) != 1:
            raise StackBudgetError(
                f"reachable indirect call has {len(rules)} resolution rules: "
                f"{caller_name}"
            )
        resolved: set[str] = set()
        rule_index, rule = rules[0]
        self.indirect_rule_callers.setdefault(rule_index, set()).add(caller)
        for pattern in rule.targets:
            matches = {
                key
                for key, node in self.nodes.items()
                if node.frame is not None
                and any(
                    pattern.search(identity)
                    for identity in _node_identities(key, node)
                )
            }
            if len(matches) != 1:
                raise StackBudgetError(
                    "indirect target pattern must resolve one exact static "
                    f"framed definition: {pattern.pattern} "
                    f"(caller {caller_name}, matches={sorted(matches)})"
                )
            if any(self.nodes[key].kinds != {"static"} for key in matches):
                raise StackBudgetError(
                    "indirect target pattern resolved a non-static frame: "
                    f"{pattern.pattern} (caller {caller_name})"
                )
            if resolved & matches:
                raise StackBudgetError(
                    "indirect target patterns overlap one compiled definition: "
                    f"{pattern.pattern} (caller {caller_name})"
                )
            resolved.update(matches)
        return resolved

    def _visit(self, key: str, active: list[str]) -> tuple[int, list[str]]:
        if key in self.memo:
            return self.memo[key]
        if key in active:
            cycle = " -> ".join(self._display(item) for item in active + [key])
            raise StackBudgetError(f"reachable recursion/callgraph cycle: {cycle}")
        node = self.nodes.get(key)
        if node is None:
            raise StackBudgetError(f"missing callgraph node: {key}")
        if node.frame is None:
            origin = _frameless_origin(node, self.project_root, key)
            if origin == "project":
                label = "C1/C2 alias"
                family = _abi_construction_family(key)
                candidates = _project_abi_alias_candidates(
                    key,
                    node,
                    self.nodes,
                    self.project_root,
                    self.object_symbols,
                )
                if not candidates:
                    # GCC can emit this symbol as an alias inside another
                    # function's exact `.text` section, which leaves no `.su`
                    # row and no `.ci` node for it.  Only ELF body identity
                    # resolves that case.
                    candidates = _project_folded_body_candidates(
                        key,
                        node,
                        self.nodes,
                        self.project_root,
                        self.object_symbols,
                    )
                    label = "folded body"
                if len(candidates) != 1:
                    if family is not None and family[3] == 1:
                        raise StackBudgetError(
                            "reachable project C1/D1 alias must resolve one "
                            "exact framed C2/D2 definition: "
                            f"{node.name}, matches={sorted(candidates)}"
                        )
                    raise StackBudgetError(
                        "reachable frameless node has project origin: "
                        f"{node.name}, foldedMatches={sorted(candidates)}"
                    )
                target = next(iter(candidates))
                self.abi_aliases[key] = target
                size, path = self._visit(target, active + [key])
                result = size, [f"[{label}] {node.name}"] + path
                self.memo[key] = result
                return result
            if origin != "external":
                raise StackBudgetError(
                    f"reachable frameless node has {origin} origin: "
                    f"{node.name}"
                )
            identities = _node_identities(key, node)
            rules = [
                index
                for index, pattern in enumerate(self.external)
                if any(pattern.search(identity) for identity in identities)
            ]
            if len(rules) != 1:
                raise StackBudgetError(
                    f"reachable external frame has {len(rules)} exact rules: "
                    f"{node.name}"
                )
            self.external_rule_nodes.setdefault(rules[0], set()).add(key)
            return 0, [f"[external] {node.name}"]
        if node.kinds != {"static"}:
            raise StackBudgetError(
                f"reachable non-static/dynamic frame {sorted(node.kinds)}: "
                f"{node.name}"
            )
        self.reachable.add(key)
        children = set(self.edges.get(key, set()))
        if "__indirect_call" in children:
            children.remove("__indirect_call")
            children.update(self._resolve_indirect(key))
        bodies = _thunk_body_children(children)
        if bodies:
            children -= bodies
            children.add(_thunk_body_forwarding_key(key, node, bodies, self.nodes))
        best_size = 0
        best_path: list[str] = []
        for child in sorted(children):
            size, path = self._visit(child, active + [key])
            if size > best_size:
                best_size = size
                best_path = path
        result = node.frame + best_size, [node.name] + best_path
        self.memo[key] = result
        return result

    def analyze(self) -> list[tuple[str, int, list[str]]]:
        configured_entry_keys = {
            key
            for key, node in self.nodes.items()
            if node.frame is not None and _matches_node(self.entries, key, node)
        }
        if not configured_entry_keys:
            raise StackBudgetError("no configured setup/loop entry was compiled")
        constructor_roots = _global_constructor_roots(self.nodes)
        entry_keys = configured_entry_keys | constructor_roots
        invalid_entries = []
        for pattern in self.entries:
            matches = {
                key
                for key in configured_entry_keys
                if any(
                    pattern.search(identity)
                    for identity in _node_identities(key, self.nodes[key])
                )
            }
            if len(matches) != 1:
                invalid_entries.append(
                    {
                        "pattern": pattern.pattern,
                        "matches": sorted(self._display(key) for key in matches),
                    }
                )
        if invalid_entries:
            raise StackBudgetError(
                "entry patterns must each bind one exact compiled entry: "
                f"{invalid_entries}"
            )
        results = [
            (
                key if key in constructor_roots else self.nodes[key].name,
                *self._visit(key, []),
            )
            for key in sorted(entry_keys)
        ]
        invalid_rules = [
            {
                "index": index,
                "callers": sorted(
                    self._display(key)
                    for key in self.indirect_rule_callers.get(index, set())
                ),
            }
            for index in range(len(self.indirect))
            if len(self.indirect_rule_callers.get(index, set())) != 1
        ]
        if invalid_rules:
            raise StackBudgetError(
                "indirect resolution rules must each bind one exact "
                f"reachable caller: {invalid_rules}"
            )
        invalid_external = [
            {
                "index": index,
                "nodes": sorted(
                    self._display(key)
                    for key in self.external_rule_nodes.get(index, set())
                ),
            }
            for index in range(len(self.external))
            if len(self.external_rule_nodes.get(index, set())) != 1
        ]
        if invalid_external:
            raise StackBudgetError(
                "external leaf rules must each bind one exact reachable "
                f"node: {invalid_external}"
            )
        return results


def analyze(
    evidence: Path,
    contract_path: Path,
    *,
    project_root: Path,
    execution_trace: Path,
    source_manifest: Path,
    toolchain_manifest: Path,
    build_context: Path,
    release_spec: Path,
    generated_sdkconfig: Path,
) -> dict[str, object]:
    _require_real_directory(evidence, "stack evidence directory")
    contract = _load_contract(contract_path)
    (
        graph_paths,
        usage_paths,
        manifest,
        object_symbols,
        object_control_flow,
    ) = _verify_evidence(
        evidence,
        contract,
        project_root=project_root,
        execution_trace=execution_trace,
        source_manifest=source_manifest,
        toolchain_manifest=toolchain_manifest,
        build_context=build_context,
        release_spec=release_spec,
        generated_sdkconfig=generated_sdkconfig,
    )
    entries = _compile_patterns(
        contract.get("entryPatterns"), "entryPatterns", allow_empty=False
    )
    external = _compile_patterns(
        contract.get("externalLeafPatterns"), "externalLeafPatterns"
    )
    unreachable = _compile_patterns(
        contract.get("unreachableLargeFramePatterns"),
        "unreachableLargeFramePatterns",
    )
    required = _compile_patterns(
        contract.get("requiredFunctionPatterns"),
        "requiredFunctionPatterns",
        allow_empty=False,
    )
    indirect = _indirect_rules(contract.get("indirectTargets"))
    nodes, edges, builtin_indirect_artifacts = _verified_graphs(
        graph_paths,
        evidence,
        object_symbols,
        object_control_flow,
    )
    rows = _parse_stack_usage(usage_paths, evidence)
    _validate_global_constructor_parity(nodes, rows, object_symbols)

    non_static_rows = [
        f"{row.name} ({row.kind})" for row in rows if row.kind != "static"
    ]
    if non_static_rows:
        raise StackBudgetError(
            "non-static/dynamic stack-usage rows: " + "; ".join(non_static_rows)
        )

    for pattern in required:
        matches = {
            key
            for key, node in nodes.items()
            if node.frame is not None
            and any(
                pattern.search(identity)
                for identity in _node_identities(key, node)
            )
        }
        if len(matches) != 1:
            raise StackBudgetError(
                "required function pattern must bind one exact compiled "
                f"function: {pattern.pattern}, matches={sorted(matches)}"
            )

    analyzer = StackAnalyzer(
        nodes,
        edges,
        entries,
        external,
        indirect,
        project_root,
        object_symbols,
    )
    entries_result = analyzer.analyze()
    # The callgraph is the reachability authority. Do not depend solely on a
    # presentation-name join back to .su: GCC can spell template or
    # internal-linkage identities differently in those paired artifacts.
    # Otherwise a reachable large .ci frame could be disguised as an allowed
    # unreachable .su row.
    reachable_node_oversize = sorted(
        (
            nodes[key].name,
            int(nodes[key].frame),
            sorted(nodes[key].translation_units),
        )
        for key in analyzer.reachable
        if nodes[key].frame is not None
        and int(nodes[key].frame) > LARGE_FRAME_BYTES
    )
    if reachable_node_oversize:
        raise StackBudgetError(
            "reachable callgraph frame exceeds 1024 bytes: "
            + "; ".join(
                f"{name} ({frame} bytes, tus={translation_units})"
                for name, frame, translation_units in reachable_node_oversize
            )
        )
    ceiling = int(contract["knownProjectCeilingBytes"])
    for name, total, path in entries_result:
        if total > ceiling:
            raise StackBudgetError(
                f"known-project stack ceiling exceeded: {name}={total} > "
                f"{ceiling}; path={' -> '.join(path)}"
            )
        if name in _global_constructor_roots(nodes):
            startup_stack = int(contract["startupStackBytes"])
            reserve = int(contract["externalRuntimeReserveBytes"])
            safety = int(contract["constructorSafetyFloorBytes"])
            constructor_ceiling = startup_stack - reserve - safety
            if total > constructor_ceiling:
                raise StackBudgetError(
                    "global constructor startup-stack ceiling exceeded: "
                    f"{name}={total} > {constructor_ceiling}; "
                    f"path={' -> '.join(path)}"
                )

    large: list[dict[str, object]] = []
    unclassified: list[str] = []
    reachable_oversize: list[str] = []
    unreachable_rule_rows: dict[int, set[str]] = {}
    for row in sorted(rows, key=lambda item: (-item.frame, item.name)):
        if row.frame <= LARGE_FRAME_BYTES:
            continue
        reachable_row = any(
            row.translation_unit in nodes[key].translation_units
            and row.name == _normalized_name(nodes[key].name)
            for key in analyzer.reachable
        )
        classification = "reachable" if reachable_row else "unreachable"
        if reachable_row:
            reachable_oversize.append(f"{row.name} ({row.frame} bytes)")
        else:
            identities = (
                row.name,
                f"{row.translation_unit}:{row.name}",
            )
            matching_rules = [
                index
                for index, pattern in enumerate(unreachable)
                if any(pattern.search(identity) for identity in identities)
            ]
            if len(matching_rules) != 1:
                classification = "unclassified"
                unclassified.append(
                    f"{row.name} ({row.frame} bytes, "
                    f"rules={len(matching_rules)})"
                )
            else:
                unreachable_rule_rows.setdefault(
                    matching_rules[0], set()
                ).add(f"{row.translation_unit}:{row.name}")
        large.append(
            {
                "name": row.name,
                "bytes": row.frame,
                "kind": row.kind,
                "classification": classification,
                "source": row.source,
            }
        )
    if reachable_oversize:
        raise StackBudgetError(
            "reachable frame exceeds 1024 bytes: "
            + "; ".join(reachable_oversize)
        )
    if unclassified:
        raise StackBudgetError(
            "unclassified >1024-byte production frames: " + "; ".join(unclassified)
        )
    invalid_unreachable_rules = [
        {
            "index": index,
            "rows": sorted(unreachable_rule_rows.get(index, set())),
        }
        for index in range(len(unreachable))
        if len(unreachable_rule_rows.get(index, set())) != 1
    ]
    if invalid_unreachable_rules:
        raise StackBudgetError(
            "unreachable large-frame rules must each bind one exact row: "
            f"{invalid_unreachable_rules}"
        )

    return {
        "schema": REPORT_SCHEMA,
        "role": contract["role"],
        "knownProjectCeilingBytes": ceiling,
        "externalRuntimeReserveBytes": contract["externalRuntimeReserveBytes"],
        "loopSafetyFloorBytes": contract["loopSafetyFloorBytes"],
        "taskStackBytes": contract["taskStackBytes"],
        "startupStackBytes": contract["startupStackBytes"],
        "constructorSafetyFloorBytes": contract[
            "constructorSafetyFloorBytes"
        ],
        "executionTraceSha256": manifest["executionTraceSha256"],
        "maxReachableFrameBytes": LARGE_FRAME_BYTES,
        "projectTranslationUnitSetSha256": manifest[
            "projectTranslationUnitSetSha256"
        ],
        "translationUnitCount": len(graph_paths),
        "globalConstructorRootCount": len(_global_constructor_roots(nodes)),
        "abiConstructionAliases": [
            {
                "source": source,
                "target": target,
                "signature": nodes[source].name,
            }
            for source, target in sorted(analyzer.abi_aliases.items())
        ],
        "compilerBuiltinIndirectArtifacts": builtin_indirect_artifacts,
        "entries": [
            {"name": name, "knownProjectBytes": total, "path": path}
            for name, total, path in entries_result
        ],
        "largeFrames": large,
        "reachableFunctionCount": len(analyzer.reachable),
    }


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--execution-trace", type=Path, required=True)
    parser.add_argument("--source-manifest", type=Path, required=True)
    parser.add_argument("--toolchain-manifest", type=Path, required=True)
    parser.add_argument("--build-context", type=Path, required=True)
    parser.add_argument("--release-spec", type=Path, required=True)
    parser.add_argument("--generated-sdkconfig", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    arguments = _arguments(sys.argv[1:] if argv is None else argv)
    try:
        report = analyze(
            arguments.evidence,
            arguments.contract,
            project_root=arguments.project_root,
            execution_trace=arguments.execution_trace,
            source_manifest=arguments.source_manifest,
            toolchain_manifest=arguments.toolchain_manifest,
            build_context=arguments.build_context,
            release_spec=arguments.release_spec,
            generated_sdkconfig=arguments.generated_sdkconfig,
        )
    except (OSError, StackBudgetError) as exc:
        print(f"production stack budget: FAIL: {exc}", file=sys.stderr)
        return 1
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n"
    if arguments.report is not None:
        arguments.report.write_text(encoded, encoding="utf-8")
    sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
