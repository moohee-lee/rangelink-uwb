#!/usr/bin/env python3
"""Source-order contract for migration guard lazy role allocation/release."""

from __future__ import annotations

import argparse
import re
from pathlib import Path


def require(text: str, token: str, scope: str) -> int:
    position = text.find(token)
    if position < 0:
        raise AssertionError(f"{scope}: missing {token!r}")
    return position


def function_body(source: str, signature: str) -> str:
    start = source.find(signature)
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
        source, "ProductionMigrationBootGuard::ProductionMigrationBootGuard()"
    )
    if "allocateMigrationBootGuardStorage" in constructor or ".reserve(" in constructor:
        raise AssertionError("constructor must remain allocation-free")

    begin = function_body(source, "bool ProductionMigrationBootGuard::begin(")
    require(begin, "if (impl_ == nullptr) {", "lazy begin")
    allocation = require(begin, "allocateMigrationBootGuardStorage(", "begin")
    placement = require(begin, "new (storage) Impl()", "begin")
    evidence = require(begin, "impl_->evidence.begin(", "begin")
    authority = require(begin, "impl_->authority_store.load(", "begin")
    if not allocation < placement < evidence < authority:
        raise AssertionError(
            "object graph must be complete before evidence/store observation"
        )
    for forbidden_before_allocation in (
        "journal_store.load(",
        "lifecycle.load(",
        "issueRescueOtaPreTlsSessionAdmission(",
        "commit(",
    ):
        position = begin.find(forbidden_before_allocation)
        if 0 <= position < allocation:
            raise AssertionError(
                "operation precedes lazy allocation: "
                f"{forbidden_before_allocation}"
            )

    allocator = function_body(
        source, "void *allocateRole2AuthenticatedInstallWorkingSet("
    )
    role2_gate = require(
        allocator,
        "#if RANGELINK_OTA_IMAGE_ROLE == 2",
        "Role2 allocation projection",
    )
    role2_allocation = require(
        allocator,
        "return allocateMigrationBootGuardStorage(bytes, alignof(uint64_t));",
        "Role2 allocation projection",
    )
    other_roles = require(
        allocator, "#else", "non-Role2 allocation projection"
    )
    refused = require(
        allocator, "return nullptr;", "non-Role2 allocation projection"
    )
    if not role2_gate < role2_allocation < other_roles < refused:
        raise AssertionError(
            "only Role2 may allocate rescue working sets"
        )
    projection_end = require(
        allocator[other_roles:], "#endif", "allocation projection end"
    ) + other_roles
    role2_branch = allocator[role2_gate:other_roles]
    other_role_branch = allocator[
        other_roles + len("#else") : projection_end
    ]
    if role2_branch.count("allocateMigrationBootGuardStorage(") != 1:
        raise AssertionError("Role2 allocator branch must have one allocation")
    normalized_other_role_branch = re.sub(
        r"/\*.*?\*/|//[^\n]*", "", other_role_branch, flags=re.DOTALL
    )
    normalized_other_role_branch = "".join(
        normalized_other_role_branch.split()
    )
    if normalized_other_role_branch != "(void)bytes;returnnullptr;":
        raise AssertionError(
            "non-Role2 allocator branch must only refuse the allocation"
        )

    impl_start = require(
        source,
        "struct ProductionMigrationBootGuard::Impl",
        "migration guard implementation",
    )
    impl_constructor_end = source.find("    void resetOutcome()", impl_start)
    if impl_constructor_end < 0:
        raise AssertionError("migration guard constructor boundary is missing")
    impl_constructor = source[impl_start:impl_constructor_end]
    service_reserve = require(
        impl_constructor,
        "service_start_working_set.reserve(",
        "unconditional service working-set projection",
    )
    install_reserve = require(
        impl_constructor,
        "install_working_set.reserve(",
        "unconditional install working-set projection",
    )
    if service_reserve >= install_reserve:
        raise AssertionError(
            "service working set must reserve before authenticated install"
        )
    if "#if RANGELINK_OTA_IMAGE_ROLE" in impl_constructor:
        raise AssertionError(
            "constructor must retain allocator dispatch in every role"
        )
    service_reserve_call = (
        "(void)service_start_working_set.reserve(\n"
        "            kRole2RescueServiceStartWorkingSetOperations);"
    )
    install_reserve_call = (
        "(void)install_working_set.reserve(\n"
        "            kRole2AuthenticatedInstallWorkingSetOperations);"
    )
    if (
        impl_constructor.count(service_reserve_call) != 1
        or impl_constructor.count(install_reserve_call) != 1
    ):
        raise AssertionError(
            "constructor working sets must bind their exact operations tables"
        )
    for operations_name in (
        "kRole2AuthenticatedInstallWorkingSetOperations",
        "kRole2RescueServiceStartWorkingSetOperations",
    ):
        operations = require(source, operations_name, "Role2 operations table")
        opening = source.find("{", operations)
        closing = source.find("};", opening)
        if opening < 0 or closing < 0:
            raise AssertionError(f"{operations_name}: malformed initializer")
        entries = tuple(
            entry.strip()
            for entry in source[opening + 1 : closing].split(",")
            if entry.strip()
        )
        expected_entries = (
            "nullptr",
            "&allocateRole2AuthenticatedInstallWorkingSet",
            "&scrubRole2AuthenticatedInstallWorkingSet",
            "&releaseRole2AuthenticatedInstallWorkingSet",
        )
        if entries != expected_entries:
            raise AssertionError(
                f"{operations_name}: exact callback table differs: {entries!r}"
            )
    require(
        begin,
        "#if RANGELINK_OTA_IMAGE_ROLE == 2\n"
        "        if (!candidate->service_start_working_set.ready()",
        "Role2 begin projection",
    )
    require(
        begin,
        "impl_->begin_started && !impl_->bootstrap_retry_allowed",
        "single bounded pristine-bootstrap retry",
    )
    require(
        begin,
        "impl_->bootstrap_path_observed = true;",
        "pristine-bootstrap history latch",
    )

    release = function_body(
        source,
        "ProductionMigrationBootGuard::releaseOwnedImplementation(",
    )
    for token in (
        "__atomic_compare_exchange_n(",
        "productionMigrationBootGuardReleaseDecision(facts)",
        "impl_ = nullptr",
        "prior->~Impl()",
        "releaseMigrationBootGuardStorage(prior, sizeof(Impl))",
    ):
        require(release, token, "release")
    if "delete " in release or "free(" in release:
        raise AssertionError("release must use the scrubbed INTERNAL backend")

    early_release = function_body(
        source,
        "ProductionMigrationBootGuard::releaseLegacyBootDecisionBeforeOta()",
    )
    for token in (
        "#if RANGELINK_OTA_IMAGE_ROLE == 1",
        "releaseOwnedImplementation(true)",
        "ProductionMigrationBootGuardReleaseStatus::InvalidState",
        "ProductionMigrationLegacyBootHandoffReceipt(",
    ):
        require(early_release, token, "Role1-only early handoff")
    require(
        release,
        "productionMigrationLegacyBootHandoffReleaseDecision(facts)",
        "non-bootstrap release policy",
    )

    require(
        header,
        "releaseAfterNormalRuntimeHandoff();",
        "public typed release API",
    )
    require(
        header,
        "releaseLegacyBootDecisionBeforeOta();",
        "Role1 pre-OTA typed handoff API",
    )
    for token in (
        "class ProductionMigrationLegacyBootHandoffReceipt final",
        "ProductionMigrationLegacyBootHandoffReceipt(\n"
        "        const ProductionMigrationLegacyBootHandoffReceipt &) = delete;",
        "bool released() const",
        "bool bootstrap_path_observed;",
    ):
        require(header, token, "typed handoff receipt contract")
    require(
        header,
        "alignas(uint32_t) uint32_t begin_state_;",
        "one-shot begin latch",
    )
    require(
        header,
        "alignas(uint32_t) uint32_t release_state_;",
        "one-shot release latch",
    )

    # Preserve the eFuse API contract: base_mac is deliberately not read or
    # pre-initialized before a successful full six-byte platform fill.
    hardware_identity = function_body(
        source, "bool buildProductionHardwareIdentity("
    )
    base_mac = require(hardware_identity, "uint8_t base_mac[6];", "hardware ID")
    efuse = require(
        hardware_identity,
        "esp_efuse_mac_get_default(base_mac) != ESP_OK",
        "hardware ID",
    )
    failure_scrub = require(
        hardware_identity,
        "CryptoProvider::secureZero(base_mac, sizeof(base_mac));",
        "hardware ID",
    )
    if not base_mac < efuse < failure_scrub:
        raise AssertionError("base_mac fill/failure scrub invariant changed")
    if "uint8_t base_mac[6] =" in hardware_identity:
        raise AssertionError("base_mac must not gain a partial-fill assumption")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--header", type=Path, required=True)
    arguments = parser.parse_args()
    verify(arguments.source.resolve(), arguments.header.resolve())
    print("platform migration memory projection source contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
