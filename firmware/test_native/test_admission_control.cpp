#include "test_support.h"

#include "rangelink_production/admission_control.h"

using namespace rangelink::production;

bool testAbsoluteAdmissionDeadline() {
    AbsoluteAdmissionDeadline deadline;
    RL_CHECK(!deadline.active());
    RL_CHECK(!deadline.expired(100));

    deadline.arm(100, 50);
    RL_CHECK(deadline.active());
    RL_CHECK(!deadline.expired(149));
    RL_CHECK(deadline.expired(150));
    RL_CHECK(deadline.expired(99));

    deadline.clear();
    RL_CHECK(!deadline.active());
    RL_CHECK(!deadline.expired(UINT64_MAX));

    deadline.arm(UINT64_MAX - 5U, 10);
    RL_CHECK(!deadline.expired(UINT64_MAX - 1U));
    RL_CHECK(deadline.expired(UINT64_MAX));
    return true;
}

bool testIpv4PeerCooldownTable() {
    Ipv4PeerCooldownTable table;
    constexpr uint32_t first = 0x01020304U;
    RL_CHECK(!table.isBlocked(first, 1000));
    table.recordFailure(first, 1000);
    RL_CHECK(table.isBlocked(first, 1000));
    RL_CHECK(table.isBlocked(first, 999));
    RL_CHECK(table.isBlocked(first, 1000 + kLanPeerCooldownMs - 1U));
    RL_CHECK(!table.isBlocked(first, 1000 + kLanPeerCooldownMs));

    table.recordFailure(first, 40000);
    table.recordAuthenticated(first);
    RL_CHECK(!table.isBlocked(first, 40000));

    for (uint32_t address = 1; address <= kLanPeerCooldownCapacity; ++address) {
        table.recordFailure(address, address * 10U);
    }
    table.recordFailure(99, 100);
    RL_CHECK(!table.isBlocked(1, 100));
    RL_CHECK(table.isBlocked(2, 100));
    RL_CHECK(table.isBlocked(99, 100));
    return true;
}
