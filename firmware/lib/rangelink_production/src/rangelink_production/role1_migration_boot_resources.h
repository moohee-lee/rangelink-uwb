#pragma once

#include <stdint.h>

namespace rangelink {
namespace production {

// Host-testable decision for the one-way boot-working-set handoff.  The
// working set itself remains private to the Role-1 platform owner; callers see
// no storage pointer and cannot release it while a reconcile attempt, retained
// phase-12 read, recovery boundary, or network/radio owner is live.
enum class Role1MigrationBootWorkingSetReleaseDecision : uint8_t {
    Release = 0,
    AlreadyReleased,
    Busy,
    InvalidState,
};

struct Role1MigrationBootWorkingSetReleaseFacts {
    bool working_set_present;
    bool authoritative_boot_decision_complete;
    bool working_set_idle;
    bool phase12_consume_working_set_idle;
    bool recovery_windows_closed;
    bool network_and_radio_plane_stopped;
};

inline Role1MigrationBootWorkingSetReleaseDecision
role1MigrationBootWorkingSetReleaseDecision(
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

} // namespace production
} // namespace rangelink
