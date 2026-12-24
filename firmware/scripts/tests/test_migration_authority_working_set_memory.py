#!/usr/bin/env python3
"""Source contract for the bounded migration-authority INTERNAL arena."""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "lib/rangelink_production/src/migration_authority.cpp"
HEADER = (
    ROOT
    / "lib/rangelink_production/src/rangelink_production/migration_authority.h"
)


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


def position(body: str, token: str) -> int:
    result = body.find(token)
    if result < 0:
        raise AssertionError(f"missing token {token!r}")
    return result


class MigrationAuthorityWorkingSetMemoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.header = HEADER.read_text(encoding="utf-8")

    def test_large_slots_are_not_linker_reserved(self) -> None:
        self.assertNotIn("static DRAM_ATTR AuthorityPrivateWorkingSet", self.source)
        self.assertNotIn(
            "alignas(max_align_t) static AuthorityPrivateWorkingSet", self.source
        )
        self.assertIn(
            "AuthorityPrivateWorkingSet *g_authority_private_working_sets[",
            self.source,
        )

    def test_esp_allocations_are_internal_and_bounded(self) -> None:
        allocator = function_body(
            self.source, "AuthorityPrivateWorkingSet *allocateAuthorityWorkingSetStorage("
        )
        self.assertIn("MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT", allocator)
        self.assertIn("heap_caps_aligned_alloc(", allocator)
        self.assertIn("sizeof(AuthorityPrivateWorkingSet)", allocator)
        self.assertIn("alignof(AuthorityPrivateWorkingSet)", allocator)
        self.assertNotIn("heap_caps_malloc(", allocator)
        self.assertIn("::new (storage) AuthorityPrivateWorkingSet{}", allocator)
        self.assertNotIn("MALLOC_CAP_SPIRAM", allocator)
        self.assertIn(
            "static_assert(sizeof(AuthorityPrivateWorkingSet) == 12040",
            self.source,
        )
        self.assertIn(
            "static_assert(sizeof(AtomicMigrationAuthorityStore) == 2024",
            self.source,
        )

    def test_pair_is_complete_before_ready_publication(self) -> None:
        initialize = function_body(
            self.source, "bool initializeAuthorityWorkingSetArena()"
        )
        transition = position(initialize, "kAuthorityWorkingSetPoolTransition")
        first = position(initialize, "allocateAuthorityWorkingSetStorage(0)")
        second = position(initialize, "allocateAuthorityWorkingSetStorage(1)")
        publish_first = position(
            initialize, "g_authority_private_working_sets[0] = first;"
        )
        publish_second = position(
            initialize, "g_authority_private_working_sets[1] = second;"
        )
        ready = initialize.rfind("kAuthorityWorkingSetPoolAnchor")
        self.assertLess(transition, first)
        self.assertLess(first, second)
        self.assertLess(second, publish_first)
        self.assertLess(publish_first, publish_second)
        self.assertLess(publish_second, ready)
        second_failure = initialize[second:publish_first]
        self.assertIn("releaseAuthorityWorkingSetStorage(first)", second_failure)
        self.assertIn("UINT32_C(0)", second_failure)

    def test_nested_lease_does_not_allocate_after_ready(self) -> None:
        acquire = function_body(
            self.source, "AuthorityPrivateWorkingSet *acquireAuthorityWorkingSet("
        )
        reference = position(
            acquire, "acquireAuthorityWorkingSetArenaReference()"
        )
        slot_claim = position(acquire, "__atomic_compare_exchange_n(")
        pointer = position(acquire, "g_authority_private_working_sets[index]")
        self.assertLess(reference, slot_claim)
        self.assertLess(slot_claim, pointer)
        self.assertNotIn("allocateAuthorityWorkingSetStorage(", acquire)

    def test_last_release_wipes_full_objects_before_free(self) -> None:
        scrub = function_body(self.source, "void scrubAuthorityWorkingSet(")
        self.assertIn("CryptoProvider::secureZero(&working, sizeof(working))", scrub)
        release_storage = function_body(
            self.source, "void releaseAuthorityWorkingSetStorage("
        )
        wipe = position(release_storage, "CryptoProvider::secureZero(")
        self.assertIn("sizeof(AuthorityPrivateWorkingSet)", release_storage)
        self.assertIn("all_releases_zeroized && zeroized", release_storage)
        esp_free = position(release_storage, "heap_caps_free(working)")
        native_free = position(release_storage, "::operator delete(working)")
        self.assertLess(wipe, esp_free)
        self.assertLess(wipe, native_free)

        release_reference = function_body(
            self.source, "void releaseAuthorityWorkingSetArenaReference()"
        )
        transition = position(
            release_reference, "kAuthorityWorkingSetPoolTransition"
        )
        release_first = position(
            release_reference, "releaseAuthorityWorkingSetStorage(first)"
        )
        release_second = position(
            release_reference, "releaseAuthorityWorkingSetStorage(second)"
        )
        empty = release_reference.rfind("UINT32_C(0)")
        self.assertLess(transition, release_first)
        self.assertLess(release_first, release_second)
        self.assertLess(release_second, empty)

    def test_header_preserves_transactional_two_slot_contract(self) -> None:
        self.assertIn(
            "transactionally reserves both bounded INTERNAL-heap working sets",
            self.header,
        )
        self.assertIn(
            "leases the already-reserved second", self.header
        )
        self.assertNotIn("size_t slot_;", self.header)
        self.assertIn("bool all_releases_zeroized;", self.header)


if __name__ == "__main__":
    unittest.main()
