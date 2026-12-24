#include <stdint.h>
#include <stdio.h>

#include "rangelink_production/role1_migration_boot_resources.h"

using namespace rangelink::production;

#define CHECK(expression)                                                       \
    do {                                                                        \
        if (!(expression)) {                                                    \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",                  \
                    __FILE__, __LINE__, #expression);                           \
            return false;                                                       \
        }                                                                       \
    } while (false)

namespace {

Role1MigrationBootWorkingSetReleaseDecision expectedDecision(
    const Role1MigrationBootWorkingSetReleaseFacts &facts
) {
    if (!facts.working_set_present) {
        return Role1MigrationBootWorkingSetReleaseDecision::AlreadyReleased;
    }
    if (!facts.authoritative_boot_decision_complete) {
        return Role1MigrationBootWorkingSetReleaseDecision::InvalidState;
    }
    if (!facts.working_set_idle ||
        !facts.phase12_consume_working_set_idle ||
        !facts.recovery_windows_closed ||
        !facts.network_and_radio_plane_stopped) {
        return Role1MigrationBootWorkingSetReleaseDecision::Busy;
    }
    return Role1MigrationBootWorkingSetReleaseDecision::Release;
}

bool testEveryFactCombinationIsFailClosed() {
    for (uint8_t mask = 0; mask < 64U; ++mask) {
        const Role1MigrationBootWorkingSetReleaseFacts facts{
            (mask & 0x01U) != 0,
            (mask & 0x02U) != 0,
            (mask & 0x04U) != 0,
            (mask & 0x08U) != 0,
            (mask & 0x10U) != 0,
            (mask & 0x20U) != 0,
        };
        CHECK(role1MigrationBootWorkingSetReleaseDecision(facts) ==
              expectedDecision(facts));
    }
    return true;
}

bool testReleaseRequiresEveryAuthorityAndQuiescenceFact() {
    Role1MigrationBootWorkingSetReleaseFacts facts{
        true, true, true, true, true, true,
    };
    CHECK(role1MigrationBootWorkingSetReleaseDecision(facts) ==
          Role1MigrationBootWorkingSetReleaseDecision::Release);

    bool *const required[] = {
        &facts.authoritative_boot_decision_complete,
        &facts.working_set_idle,
        &facts.phase12_consume_working_set_idle,
        &facts.recovery_windows_closed,
        &facts.network_and_radio_plane_stopped,
    };
    for (bool *condition : required) {
        *condition = false;
        CHECK(role1MigrationBootWorkingSetReleaseDecision(facts) !=
              Role1MigrationBootWorkingSetReleaseDecision::Release);
        *condition = true;
    }
    return true;
}

bool testMissingWorkingSetIsIdempotentButCannotAuthorizeRuntime() {
    const Role1MigrationBootWorkingSetReleaseFacts facts{
        false, false, false, false, false, false,
    };
    CHECK(role1MigrationBootWorkingSetReleaseDecision(facts) ==
          Role1MigrationBootWorkingSetReleaseDecision::AlreadyReleased);
    return true;
}

} // namespace

int main() {
    const struct {
        const char *name;
        bool (*run)();
    } tests[] = {
        {"all fact combinations", testEveryFactCombinationIsFailClosed},
        {"release requires all facts",
         testReleaseRequiresEveryAuthorityAndQuiescenceFact},
        {"missing set is idempotent",
         testMissingWorkingSetIsIdempotentButCannotAuthorizeRuntime},
    };

    size_t passed = 0;
    for (const auto &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "FAIL: %s\n", test.name);
            return 1;
        }
        ++passed;
    }
    printf("Role1 migration boot resource tests: %zu/%zu passed\n",
           passed, sizeof(tests) / sizeof(tests[0]));
    return 0;
}
