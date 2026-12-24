#include "rangelink_production/failure_journal.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

using namespace rangelink::production::diagnostic;

int main() {
    Journal journal = {};
    assert(!valid(journal));
    initialize(journal);
    assert(valid(journal) && journal.sequence == 0 && journal.count == 0);

    Snapshot previous = {};
    previous.boot = 0;
    previous.uptime_ms = 36000001ULL;
    previous.free_internal = 12000;
    previous.tls_write = -80;
    seal(previous);
    assert(valid(previous, 0));
    assert(append(journal, 4, &previous));
    assert(journal.rows[0].previous_valid == 1);
    assert(journal.rows[0].previous.uptime_ms == 36000001ULL);
    assert(journal.last_abnormal.sequence == 1);

    // More power cycles than the ring capacity must not erase the panic.
    for (unsigned boot = 2; boot <= 40; ++boot) {
        previous.boot = boot - 1;
        previous.uptime_ms += 5000;
        seal(previous);
        assert(append(journal, 1, &previous));
        assert(valid(journal));
    }
    assert(journal.count == kBootCapacity);
    assert(journal.rows[0].sequence == 33 && journal.rows[7].sequence == 40);
    assert(journal.last_abnormal.sequence == 1);
    assert(journal.last_abnormal.previous.uptime_ms == 36000001ULL);

    // Stale or torn RTC state is explicitly marked unavailable.
    previous.boot = 1;
    seal(previous);
    assert(append(journal, 3, &previous));
    assert(journal.rows[7].previous_valid == 0);
    previous.boot = journal.sequence;
    seal(previous);
    previous.free_internal ^= 1;
    assert(append(journal, 5, &previous));
    assert(journal.rows[7].previous_valid == 0);
    assert(journal.last_abnormal.sequence == 42);

    // Serialized history can be reloaded independently and rejects corruption.
    Journal reloaded = {};
    memcpy(&reloaded, &journal, sizeof(journal));
    assert(valid(reloaded));
    reloaded.rows[2].reset_reason ^= 1;
    assert(!valid(reloaded));
    Journal unchanged = reloaded;
    assert(!append(reloaded, 1, nullptr));
    assert(memcmp(&reloaded, &unchanged, sizeof(reloaded)) == 0);

    initialize(reloaded);
    reloaded.sequence = UINT32_MAX;
    reloaded.checksum = checksum(&reloaded, offsetof(Journal, checksum));
    assert(valid(reloaded));
    assert(!append(reloaded, 1, nullptr));
    printf("Failure journal: PASS (10h uptime, bounded history, pinned panic, torn RTC, durable reload, corruption, overflow)\n");
    return 0;
}
