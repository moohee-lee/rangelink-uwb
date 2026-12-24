#!/usr/bin/env python3
"""Describe unresolved production stack-contract edges from sealed evidence.

This utility is deliberately diagnostic.  It authenticates the same SCons
trace, compiler, source set, and replay artifacts as the release stack gate,
then emits caller-scoped candidates that still require a human-reviewed
contract entry.  It never edits a contract and its output is not a release
permit; ``check_production_stack_budget.py`` remains the only PASS/FAIL gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

_SCRIPT_DIRECTORY = Path(__file__).resolve().parent
if str(_SCRIPT_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIRECTORY))

import check_production_stack_budget as stack  # noqa: E402


SCHEMA = "rangelink.production-stack-derivation.v1"


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def derive(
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
    """Return authenticated, non-authoritative contract derivation facts."""

    stack._require_real_directory(evidence, "stack evidence directory")
    contract = stack._load_contract(contract_path)
    (
        graph_paths,
        usage_paths,
        manifest,
        object_symbols,
        object_control_flow,
    ) = stack._verify_evidence(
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
    nodes, edges, builtin_indirect_artifacts = stack._verified_graphs(
        graph_paths,
        evidence,
        object_symbols,
        object_control_flow,
    )
    rows = stack._parse_stack_usage(usage_paths, evidence)
    stack._validate_global_constructor_parity(nodes, rows, object_symbols)
    entries = stack._compile_patterns(
        contract.get("entryPatterns"), "entryPatterns", allow_empty=False
    )
    external = stack._compile_patterns(
        contract.get("externalLeafPatterns"), "externalLeafPatterns"
    )
    indirect = stack._indirect_rules(contract.get("indirectTargets"))
    unreachable = stack._compile_patterns(
        contract.get("unreachableLargeFramePatterns"),
        "unreachableLargeFramePatterns",
    )
    required = stack._compile_patterns(
        contract.get("requiredFunctionPatterns"),
        "requiredFunctionPatterns",
        allow_empty=False,
    )

    configured_entry_keys = {
        key
        for key, node in nodes.items()
        if node.frame is not None and stack._matches_node(entries, key, node)
    }
    constructor_roots = stack._global_constructor_roots(nodes)
    entry_keys = configured_entry_keys | constructor_roots
    entry_pattern_bindings = [
        {
            "pattern": pattern.pattern,
            "matches": sorted(
                nodes[key].name
                for key in configured_entry_keys
                if any(
                    pattern.search(identity)
                    for identity in stack._node_identities(key, nodes[key])
                )
            ),
        }
        for pattern in entries
    ]
    required_pattern_bindings = [
        {
            "pattern": pattern.pattern,
            "matches": sorted(
                node.name
                for key, node in nodes.items()
                if node.frame is not None
                and any(
                    pattern.search(identity)
                    for identity in stack._node_identities(key, node)
                )
            ),
        }
        for pattern in required
    ]

    callers: dict[str, set[str]] = {}
    for source, targets in edges.items():
        for target in targets:
            callers.setdefault(target, set()).add(source)

    reachable: set[str] = set()
    external_candidates: dict[str, dict[str, object]] = {}
    indirect_candidates: dict[str, dict[str, object]] = {}
    dynamic_candidates: dict[str, dict[str, object]] = {}
    abi_aliases: dict[str, str] = {}
    abi_alias_issues: dict[str, dict[str, object]] = {}
    thunk_body_issues: dict[str, dict[str, object]] = {}
    cycles: set[tuple[str, ...]] = set()

    def display(key: str) -> str:
        node = nodes.get(key)
        return node.name if node is not None else key

    def visit(key: str, active: tuple[str, ...]) -> None:
        if key in active:
            cycles.add(tuple(display(item) for item in active + (key,)))
            return
        if key in reachable:
            return
        node = nodes.get(key)
        if node is None:
            matching_external = [
                index
                for index, pattern in enumerate(external)
                if pattern.search(key)
            ]
            external_candidates.setdefault(
                key,
                {
                    "key": key,
                    "name": key,
                    "alreadyAllowed": len(matching_external) == 1,
                    "origin": "unknown",
                    "ruleIndices": matching_external,
                    "callers": sorted(display(item) for item in callers.get(key, set())),
                },
            )
            return
        if node.frame is None:
            # Pass the key so a label-less C1/D1 alias is classified exactly as
            # the release gate classifies it.  Without it the derivation stops at
            # those aliases, under-reports reachability, and lists them as
            # unknown-origin external candidates the gate never sees.
            origin = stack._frameless_origin(node, project_root, key)
            if origin == "project":
                candidates = stack._project_abi_alias_candidates(
                    key, node, nodes, project_root, object_symbols
                )
                if not candidates:
                    candidates = stack._project_folded_body_candidates(
                        key, node, nodes, project_root, object_symbols
                    )
                if len(candidates) == 1:
                    target = next(iter(candidates))
                    abi_aliases[key] = target
                    visit(target, active + (key,))
                else:
                    abi_alias_issues[key] = {
                        "key": key,
                        "name": node.name,
                        "candidateKeys": sorted(candidates),
                    }
                return
            matching_external = [
                index
                for index, pattern in enumerate(external)
                if any(
                    pattern.search(identity)
                    for identity in stack._node_identities(key, node)
                )
            ]
            external_candidates.setdefault(
                key,
                {
                    "key": key,
                    "name": node.name,
                    "alreadyAllowed": (
                        origin == "external"
                        and len(matching_external) == 1
                    ),
                    "origin": origin,
                    "ruleIndices": matching_external,
                    "callers": sorted(display(item) for item in callers.get(key, set())),
                },
            )
            return
        reachable.add(key)
        if node.kinds != {"static"}:
            dynamic_candidates[key] = {
                "key": key,
                "name": node.name,
                "kinds": sorted(node.kinds),
                "translationUnits": sorted(node.translation_units),
            }
        children = set(edges.get(key, set()))
        if "__indirect_call" in children:
            children.remove("__indirect_call")
            matching_rules = [
                (index, rule)
                for index, rule in enumerate(indirect)
                if any(
                    rule.caller.search(identity)
                    for identity in stack._node_identities(key, node)
                )
            ]
            resolved: set[str] = set()
            unresolved_patterns: list[str] = []
            invalid_target_bindings: list[dict[str, object]] = []
            if len(matching_rules) == 1:
                for target_pattern in matching_rules[0][1].targets:
                    matches = {
                        target_key
                        for target_key, target_node in nodes.items()
                        if target_node.frame is not None
                        and any(
                            target_pattern.search(identity)
                            for identity in stack._node_identities(
                                target_key, target_node
                            )
                        )
                    }
                    static_matches = {
                        target_key
                        for target_key in matches
                        if nodes[target_key].kinds == {"static"}
                    }
                    if len(matches) != 1 or static_matches != matches:
                        unresolved_patterns.append(target_pattern.pattern)
                        invalid_target_bindings.append(
                            {
                                "pattern": target_pattern.pattern,
                                "matches": sorted(display(item) for item in matches),
                                "staticMatches": sorted(
                                    display(item) for item in static_matches
                                ),
                            }
                        )
                    if resolved & matches:
                        invalid_target_bindings.append(
                            {
                                "pattern": target_pattern.pattern,
                                "overlaps": sorted(
                                    display(item) for item in resolved & matches
                                ),
                            }
                        )
                    resolved.update(matches)
            indirect_candidates[key] = {
                "key": key,
                "name": node.name,
                "ruleCount": len(matching_rules),
                "ruleIndices": [index for index, _ in matching_rules],
                "resolvedTargets": sorted(display(item) for item in resolved),
                "unresolvedTargetPatterns": sorted(unresolved_patterns),
                "invalidTargetBindings": invalid_target_bindings,
                "translationUnits": sorted(node.translation_units),
            }
            if (
                len(matching_rules) == 1
                and not unresolved_patterns
                and not invalid_target_bindings
            ):
                children.update(resolved)
        bodies = stack._thunk_body_children(children)
        if bodies:
            children -= bodies
            try:
                children.add(
                    stack._thunk_body_forwarding_key(key, node, bodies, nodes)
                )
            except stack.StackBudgetError as exc:
                thunk_body_issues[key] = {
                    "key": key,
                    "name": node.name,
                    "bodies": sorted(bodies),
                    "reason": str(exc),
                }
        for child in sorted(children):
            visit(child, active + (key,))

    for entry in sorted(entry_keys):
        visit(entry, ())

    large_frames: list[dict[str, object]] = []
    for row in sorted(rows, key=lambda item: (-item.frame, item.translation_unit, item.name)):
        if row.frame <= stack.LARGE_FRAME_BYTES:
            continue
        is_reachable = any(
            row.translation_unit in nodes[key].translation_units
            and row.name == stack._normalized_name(nodes[key].name)
            for key in reachable
        )
        identities = (row.name, f"{row.translation_unit}:{row.name}")
        matching_unreachable = [
            index
            for index, pattern in enumerate(unreachable)
            if any(pattern.search(identity) for identity in identities)
        ]
        already_allowed = (not is_reachable) and len(
            matching_unreachable
        ) == 1
        large_frames.append(
            {
                "bytes": row.frame,
                "kind": row.kind,
                "name": row.name,
                "reachableByKnownEdges": is_reachable,
                "alreadyAllowedAsUnreachable": already_allowed,
                "ruleIndices": matching_unreachable,
                "translationUnit": row.translation_unit,
            }
        )

    external_rule_nodes: dict[int, set[str]] = {}
    for key, item in external_candidates.items():
        for index in item["ruleIndices"]:
            external_rule_nodes.setdefault(index, set()).add(key)
    invalid_external_rules = [
        {
            "index": index,
            "nodes": sorted(external_rule_nodes.get(index, set())),
        }
        for index in range(len(external))
        if len(external_rule_nodes.get(index, set())) != 1
    ]
    indirect_rule_callers: dict[int, set[str]] = {}
    for key, item in indirect_candidates.items():
        for index in item["ruleIndices"]:
            indirect_rule_callers.setdefault(index, set()).add(key)
    invalid_indirect_rules = [
        {
            "index": index,
            "callers": sorted(indirect_rule_callers.get(index, set())),
        }
        for index in range(len(indirect))
        if len(indirect_rule_callers.get(index, set())) != 1
    ]
    unreachable_rule_rows: dict[int, set[str]] = {}
    for item in large_frames:
        if item["reachableByKnownEdges"]:
            continue
        for index in item["ruleIndices"]:
            unreachable_rule_rows.setdefault(index, set()).add(
                f"{item['translationUnit']}:{item['name']}"
            )
    invalid_unreachable_rules = [
        {
            "index": index,
            "rows": sorted(unreachable_rule_rows.get(index, set())),
        }
        for index in range(len(unreachable))
        if len(unreachable_rule_rows.get(index, set())) != 1
    ]

    unresolved_external = [
        item
        for item in external_candidates.values()
        if not bool(item["alreadyAllowed"])
    ]
    unresolved_indirect = [
        item
        for item in indirect_candidates.values()
        if item["ruleCount"] != 1
        or item["unresolvedTargetPatterns"]
        or item["invalidTargetBindings"]
    ]
    unsafe_large = [
        item
        for item in large_frames
        if item["reachableByKnownEdges"]
        or not item["alreadyAllowedAsUnreachable"]
    ]
    policy_edges_resolved = not (
        unresolved_external
        or unresolved_indirect
        or dynamic_candidates
        or abi_alias_issues
        or thunk_body_issues
        or cycles
        or unsafe_large
        or any(len(item["matches"]) != 1 for item in entry_pattern_bindings)
        or any(len(item["matches"]) != 1 for item in required_pattern_bindings)
        or invalid_external_rules
        or invalid_indirect_rules
        or invalid_unreachable_rules
    )
    checker_failure: str | None = None
    try:
        stack.analyze(
            evidence,
            contract_path,
            project_root=project_root,
            execution_trace=execution_trace,
            source_manifest=source_manifest,
            toolchain_manifest=toolchain_manifest,
            build_context=build_context,
            release_spec=release_spec,
            generated_sdkconfig=generated_sdkconfig,
        )
    except stack.StackBudgetError as exc:
        checker_failure = str(exc)
    checker_equivalent_pass = checker_failure is None
    return {
        "schema": SCHEMA,
        "authoritativeReleasePermit": False,
        "completeAgainstCurrentContract": checker_equivalent_pass,
        "policyEdgesResolvedOnly": policy_edges_resolved,
        "checkerEquivalentFailure": checker_failure,
        "role": contract["role"],
        "contractSha256": _file_sha256(contract_path),
        "evidenceManifestSha256": _file_sha256(
            evidence / "stack-evidence.json"
        ),
        "executionTraceSha256": manifest["executionTraceSha256"],
        "projectTranslationUnitSetSha256": manifest[
            "projectTranslationUnitSetSha256"
        ],
        "entries": sorted(
            key if key in constructor_roots else display(key)
            for key in entry_keys
        ),
        "globalConstructorRoots": sorted(constructor_roots),
        "abiConstructionAliases": [
            {
                "source": source,
                "target": target,
                "signature": nodes[source].name,
            }
            for source, target in sorted(abi_aliases.items())
        ],
        "compilerBuiltinIndirectArtifacts": builtin_indirect_artifacts,
        "unresolvedAbiConstructionAliases": sorted(
            abi_alias_issues.values(), key=lambda item: item["key"]
        ),
        "unresolvedThunkBodies": sorted(
            thunk_body_issues.values(), key=lambda item: item["key"]
        ),
        "entryPatternBindings": entry_pattern_bindings,
        "requiredFunctionPatternBindings": required_pattern_bindings,
        "reachableKnownFrameCount": len(reachable),
        "externalLeaves": sorted(
            external_candidates.values(), key=lambda item: (item["name"], item["key"])
        ),
        "unresolvedExternalLeaves": sorted(
            unresolved_external, key=lambda item: (item["name"], item["key"])
        ),
        "invalidExternalRules": invalid_external_rules,
        "indirectCallsites": sorted(
            indirect_candidates.values(), key=lambda item: (item["name"], item["key"])
        ),
        "unresolvedIndirectCallsites": sorted(
            unresolved_indirect, key=lambda item: (item["name"], item["key"])
        ),
        "invalidIndirectRules": invalid_indirect_rules,
        "dynamicFrames": sorted(
            dynamic_candidates.values(), key=lambda item: (item["name"], item["key"])
        ),
        "cycles": [list(item) for item in sorted(cycles)],
        "largeFrames": large_frames,
        "invalidUnreachableLargeFrameRules": invalid_unreachable_rules,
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
        report = derive(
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
    except (OSError, stack.StackBudgetError) as exc:
        print(f"production stack derivation: FAIL: {exc}", file=sys.stderr)
        return 1
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n"
    if arguments.report is not None:
        arguments.report.write_text(encoded, encoding="utf-8")
    sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
