#include "test_support.h"

#include <cstring>

#include "rangelink_production/platform_role1_cutover_parking_adapter.h"
#include "rangelink_production/role1_cutover_parking_resources.h"

using namespace rangelink::production;

namespace {

struct FakeCutoverAllocator {
    alignas(16) uint8_t storage[128];
    bool fail = false;
    size_t return_offset = 0;
    bool sequential = false;
    size_t next_offset = 0;
    size_t allocate_calls = 0;
    size_t scrub_calls = 0;
    size_t release_calls = 0;
    void *allocation_memory[4] = {};
    size_t allocation_bytes[4] = {};
    bool released_zero = false;
};

void *fakeAllocate(void *context, size_t bytes) {
    FakeCutoverAllocator &fake =
        *static_cast<FakeCutoverAllocator *>(context);
    const size_t offset = fake.sequential
        ? fake.next_offset
        : fake.return_offset;
    if (fake.fail || fake.allocate_calls >= 4U ||
        offset > sizeof(fake.storage) ||
        bytes > sizeof(fake.storage) - offset) {
        ++fake.allocate_calls;
        return nullptr;
    }
    void *const memory = fake.storage + offset;
    memset(memory, 0xA5, bytes);
    fake.allocation_memory[fake.allocate_calls] = memory;
    fake.allocation_bytes[fake.allocate_calls] = bytes;
    ++fake.allocate_calls;
    if (fake.sequential) fake.next_offset = offset + bytes;
    return memory;
}

void fakeScrub(void *context, void *memory, size_t bytes) {
    FakeCutoverAllocator &fake =
        *static_cast<FakeCutoverAllocator *>(context);
    ++fake.scrub_calls;
    memset(memory, 0, bytes);
}

void fakeRelease(void *context, void *memory) {
    FakeCutoverAllocator &fake =
        *static_cast<FakeCutoverAllocator *>(context);
    bool zero = false;
    for (size_t allocation = 0; allocation < 4U; ++allocation) {
        if (fake.allocation_memory[allocation] != memory) continue;
        zero = true;
        const size_t offset =
            static_cast<uint8_t *>(memory) - fake.storage;
        for (size_t index = 0;
             index < fake.allocation_bytes[allocation]; ++index) {
            if (fake.storage[offset + index] != 0U) zero = false;
        }
        break;
    }
    fake.released_zero = fake.release_calls == 0U
        ? zero
        : fake.released_zero && zero;
    ++fake.release_calls;
    (void)memory;
}

Role1CutoverParkingResourceOwner::Operations operations(
    FakeCutoverAllocator &fake
) {
    return {&fake, &fakeAllocate, &fakeScrub, &fakeRelease};
}

struct FakeWorkingLifecycle {
    size_t construct_calls = 0;
    size_t destroy_calls = 0;
    bool fail_construct = false;
    bool destroy_saw_marker = false;
};

bool constructWorking(void *context, void *memory, size_t bytes) {
    FakeWorkingLifecycle &lifecycle =
        *static_cast<FakeWorkingLifecycle *>(context);
    ++lifecycle.construct_calls;
    if (lifecycle.fail_construct || memory == nullptr || bytes < 4U) {
        return false;
    }
    memset(memory, 0x3C, bytes);
    return true;
}

void destroyWorking(void *context, void *memory, size_t bytes) {
    FakeWorkingLifecycle &lifecycle =
        *static_cast<FakeWorkingLifecycle *>(context);
    ++lifecycle.destroy_calls;
    lifecycle.destroy_saw_marker = memory != nullptr && bytes >= 4U &&
        static_cast<uint8_t *>(memory)[0] == 0x3CU;
    memset(memory, 0, bytes);
}

} // namespace

bool testRole1CutoverParkingResourceReservation() {
    {
        FakeCutoverAllocator fake = {};
        fake.fail = true;
        Role1CutoverParkingResourceOwner owner;
        RL_CHECK(!owner.reserve(operations(fake), 32U));
        RL_CHECK(!owner.ready(32U));
        RL_CHECK(owner.data() == nullptr);
        RL_CHECK(fake.allocate_calls == 1U);
        RL_CHECK(fake.scrub_calls == 0U);
        RL_CHECK(fake.release_calls == 0U);
    }

    FakeCutoverAllocator fake = {};
    {
        Role1CutoverParkingResourceOwner owner;
        RL_CHECK(owner.reserve(operations(fake), 32U));
        RL_CHECK(owner.ready(32U));
        RL_CHECK(!owner.ready(31U));
        RL_CHECK(owner.capacity() == 32U);
        RL_CHECK(owner.data() == fake.storage);
        RL_CHECK(fake.allocate_calls == 1U);
        RL_CHECK(fake.scrub_calls == 1U);
        for (size_t index = 0; index < 32U; ++index) {
            RL_CHECK(fake.storage[index] == 0U);
        }
        RL_CHECK(owner.overlaps(fake.storage, 1U));
        RL_CHECK(owner.overlaps(fake.storage + 31U, 1U));
        RL_CHECK(!owner.overlaps(fake.storage + 32U, 1U));
        RL_CHECK(!owner.overlaps(nullptr, 1U));
        RL_CHECK(!owner.reserve(operations(fake), 32U));
        RL_CHECK(fake.allocate_calls == 1U);
        memset(owner.data(), 0x5A, owner.capacity());
    }
    RL_CHECK(fake.scrub_calls == 2U);
    RL_CHECK(fake.release_calls == 1U);
    RL_CHECK(fake.released_zero);

    // Each phase reservation is all-or-nothing.  A failed boot-time legacy
    // reservation constructs nothing and remains retryable before any durable
    // request or writer boundary exists.
    {
        FakeCutoverAllocator failed = {};
        failed.fail = true;
        FakeWorkingLifecycle lifecycle = {};
        Role1CutoverParkingAdapterMemoryArena arena;
        RL_CHECK(!arena.reserveLegacy(operations(failed), 48U));
        RL_CHECK(arena.reservedBytes() == 0U);
        RL_CHECK(lifecycle.construct_calls == 0U);
        RL_CHECK(lifecycle.destroy_calls == 0U);
        RL_CHECK(failed.allocate_calls == 1U);
        RL_CHECK(failed.release_calls == 0U);
    }

    // Boot-time legacy reservation survives a recoverable, pre-boundary
    // working-set allocation failure and can be paired with a later retry.
    {
        FakeCutoverAllocator retryable = {};
        retryable.sequential = true;
        FakeWorkingLifecycle lifecycle = {};
        Role1CutoverParkingAdapterMemoryArena arena;
        RL_CHECK(arena.reserveLegacy(operations(retryable), 48U));
        retryable.fail = true;
        RL_CHECK(!arena.reserveWorking(
            operations(retryable), 32U, 16U, &lifecycle,
            &constructWorking, &destroyWorking));
        RL_CHECK(arena.legacyReady(48U));
        RL_CHECK(!arena.workingReady(32U));
        RL_CHECK(arena.reservedBytes() == 48U);
        retryable.fail = false;
        RL_CHECK(arena.reserveWorking(
            operations(retryable), 32U, 16U, &lifecycle,
            &constructWorking, &destroyWorking));
        arena.clearWorking();
        RL_CHECK(arena.legacyReady(48U));
        RL_CHECK(!arena.workingReady(32U));
        RL_CHECK(arena.reservedBytes() == 48U);
        arena.clear();
        RL_CHECK(retryable.released_zero);
    }

    // Successful reservation scrubs before construction, exposes disjoint
    // working/legacy views, is idempotent, and destroys before the final
    // whole-arena scrub and release.
    {
        FakeCutoverAllocator allocated = {};
        allocated.sequential = true;
        FakeWorkingLifecycle lifecycle = {};
        Role1CutoverParkingAdapterMemoryArena arena;
        RL_CHECK(arena.reserveLegacy(operations(allocated), 48U));
        RL_CHECK(arena.legacyReady(48U));
        RL_CHECK(!arena.workingReady(32U));
        RL_CHECK(arena.reserveWorking(
            operations(allocated), 32U, 16U, &lifecycle,
            &constructWorking, &destroyWorking));
        RL_CHECK(arena.ready(32U, 48U));
        RL_CHECK(arena.reservedBytes() == 80U);
        RL_CHECK(arena.largestBlockBytes() == 48U);
        RL_CHECK(arena.legacyCapacity() == 48U);
        RL_CHECK(arena.legacyData() != arena.workingData());
        RL_CHECK(!arena.overlaps(allocated.storage + 80U, 1U));
        for (size_t index = 0; index < 48U; ++index) {
            RL_CHECK(arena.legacyData()[index] == 0U);
        }
        RL_CHECK(arena.reserveLegacy(operations(allocated), 48U));
        RL_CHECK(arena.reserveWorking(
            operations(allocated), 32U, 16U, &lifecycle,
            &constructWorking, &destroyWorking));
        RL_CHECK(allocated.allocate_calls == 2U);
        memset(arena.legacyData(), 0xC7, arena.legacyCapacity());
        arena.clear();
        RL_CHECK(lifecycle.construct_calls == 1U);
        RL_CHECK(lifecycle.destroy_calls == 1U);
        RL_CHECK(lifecycle.destroy_saw_marker);
        RL_CHECK(allocated.scrub_calls == 4U);
        RL_CHECK(allocated.release_calls == 2U);
        RL_CHECK(allocated.released_zero);
        RL_CHECK(arena.reservedBytes() == 0U);
        arena.clear();
        RL_CHECK(allocated.release_calls == 2U);
    }

    // Misaligned storage and construction failure both scrub and release the
    // full allocation.  Neither can leave a readable legacy tail behind.
    {
        FakeCutoverAllocator misaligned = {};
        misaligned.return_offset = 1U;
        FakeWorkingLifecycle lifecycle = {};
        Role1CutoverParkingAdapterMemoryArena arena;
        RL_CHECK(arena.reserveLegacy(operations(misaligned), 48U));
        RL_CHECK(!arena.reserveWorking(
            operations(misaligned), 32U, 16U, &lifecycle,
            &constructWorking, &destroyWorking));
        RL_CHECK(lifecycle.construct_calls == 0U);
        RL_CHECK(misaligned.scrub_calls == 3U);
        RL_CHECK(misaligned.release_calls == 1U);
        arena.clear();
        RL_CHECK(misaligned.release_calls == 2U);
        RL_CHECK(misaligned.released_zero);
    }
    {
        FakeCutoverAllocator allocated = {};
        allocated.sequential = true;
        FakeWorkingLifecycle lifecycle = {};
        lifecycle.fail_construct = true;
        Role1CutoverParkingAdapterMemoryArena arena;
        RL_CHECK(arena.reserveLegacy(operations(allocated), 48U));
        RL_CHECK(!arena.reserveWorking(
            operations(allocated), 32U, 16U, &lifecycle,
            &constructWorking, &destroyWorking));
        RL_CHECK(lifecycle.construct_calls == 1U);
        RL_CHECK(lifecycle.destroy_calls == 0U);
        RL_CHECK(allocated.scrub_calls == 3U);
        RL_CHECK(allocated.release_calls == 1U);
        arena.clear();
        RL_CHECK(allocated.release_calls == 2U);
        RL_CHECK(allocated.released_zero);
    }
    return true;
}

#if defined(RANGELINK_ROLE1_CUTOVER_ADAPTER_MEMORY_STANDALONE)
int main() {
    return testRole1CutoverParkingResourceReservation() ? 0 : 1;
}
#endif
