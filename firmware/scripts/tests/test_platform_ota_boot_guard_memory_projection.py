#!/usr/bin/env python3
"""Source-order contract for OTA boot-guard lazy INTERNAL ownership."""

from __future__ import annotations

import argparse
from pathlib import Path


def require(text: str, token: str, scope: str) -> int:
    position = text.find(token)
    if position < 0:
        raise AssertionError(f"{scope}: missing {token!r}")
    return position


def function_body(source: str, signature: str, start_at: int = 0) -> str:
    start = source.find(signature, start_at)
    if start < 0:
        raise AssertionError(f"missing function signature: {signature}")
    opening = source.find("{", start)
    if opening < 0:
        raise AssertionError(f"missing function body: {signature}")
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    raise AssertionError(f"unterminated function body: {signature}")


def verify(source_path: Path, header_path: Path) -> None:
    source = source_path.read_text(encoding="utf-8")
    header = header_path.read_text(encoding="utf-8")

    constructor = function_body(
        source, "ProductionOtaBootGuard::ProductionOtaBootGuard()"
    )
    if "allocateOtaBootGuardStorage(" in constructor or "heap_caps_malloc(" in constructor:
        raise AssertionError("OTA boot-guard constructor must remain allocation-free")
    require(constructor, "impl_(nullptr)", "constructor null owner")
    require(
        constructor,
        "lifecycle_state_(kOtaBootGuardLifecycleUnbegun)",
        "constructor unbegun state",
    )

    claim = function_body(source, "void *claimOtaBootGuardBeginStorage(")
    compare_exchange = require(claim, "__atomic_compare_exchange_n(", "begin claim")
    allocation = require(claim, "allocateOtaBootGuardStorage(", "begin claim")
    reset = require(
        claim,
        "kOtaBootGuardLifecycleUnbegun,",
        "allocation-failure retry reset",
    )
    if not compare_exchange < allocation < reset:
        raise AssertionError("begin claim/allocation/retry reset order changed")

    allocation_backend = function_body(source, "void *allocateOtaBootGuardStorage(")
    require(
        allocation_backend,
        "MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT",
        "ESP INTERNAL allocation",
    )

    for signature in (
        "bool ProductionOtaBootGuard::begin(",
        "bool ProductionOtaBootGuard::beginV5Maintenance(",
    ):
        begin = function_body(source, signature)
        claim_position = require(
            begin, "claimOtaBootGuardBeginStorage(", signature
        )
        placement = require(begin, "impl_ = new (storage) Impl();", signature)
        operation = require(begin, "beginInternal(", signature)
        publish = require(
            begin, "publishOtaBootGuardBeginFinished(lifecycle_state_);", signature
        )
        if not claim_position < placement < operation < publish:
            raise AssertionError(
                f"{signature}: allocation/construction/operation/publication order changed"
            )
        before_claim = begin[:claim_position]
        for forbidden in (
            "scratch_lease.",
            "journal_store.",
            "atomic_store.",
            "protected_root.",
            "state.",
            "beginInternal(",
        ):
            if forbidden in before_claim:
                raise AssertionError(
                    f"{signature}: caller-owned evidence touched before allocation: {forbidden}"
                )

    release = function_body(source, "ProductionOtaBootGuardReleaseStatus releaseOtaBootGuardOwnedStorage(")
    for token in (
        "kOtaBootGuardLifecycleLive",
        "kOtaBootGuardLifecycleReleaseActive",
        "kOtaBootGuardLifecycleBeginActive",
        "kOtaBootGuardLifecycleReleased",
        "implementation = nullptr",
        "releaseOtaBootGuardStorage(prior, sizeof(Owned))",
    ):
        require(release, token, "one-way release")

    require(
        header,
        "alignas(uint32_t) uint32_t lifecycle_state_;",
        "aligned native atomic state",
    )
    require(
        header,
        "Unbegun -> BeginActive -> Live -> ReleaseActive -> Released.",
        "documented lifecycle",
    )
    if "release_state_" in header:
        raise AssertionError("stale two-state release latch remains in OTA guard header")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--header", type=Path, required=True)
    arguments = parser.parse_args()
    verify(arguments.source.resolve(), arguments.header.resolve())
    print("platform OTA boot-guard lazy memory source contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
