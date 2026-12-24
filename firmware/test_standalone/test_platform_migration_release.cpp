#include <atomic>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <thread>
#include <utility>

#include "rangelink_production/platform_migration.h"

using namespace rangelink::production;

namespace {

int g_failures = 0;

#define CHECK_TRUE(expression)                                                \
    do {                                                                      \
        if (!(expression)) {                                                  \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,          \
                    __LINE__, #expression);                                   \
            ++g_failures;                                                     \
            return false;                                                     \
        }                                                                     \
    } while (false)

constexpr size_t kOwnedBytes = 14808U;
#if RANGELINK_OTA_IMAGE_ROLE == 2
constexpr size_t kRole2ServiceStartBytes = 2368U;
constexpr size_t kRole2InstallBytes = 5472U;
#endif

ProductionMigrationBootGuardReleaseFacts normalFacts() {
    return {
        true,   // implementation_available
        false,  // bootstrap_path_observed
        false,  // operation_active
        false,  // service_start_working_set_busy
        false,  // authenticated_install_working_set_busy
        true,   // normal_ready
        false,  // maintenance_ready
        false,  // rescue_service_ready
        false,  // rescue_service_started
        false,  // authenticated_install_started
        false,  // v5_root_observation_outstanding
        false,  // pre_tls_evidence_active
        false,  // operational_install_evidence_active
        false,  // ota_observation_workspace_bound
        false,  // quarantined
        true,   // final_boot_decision_valid
    };
}

bool testPureReleasePolicyCoversEveryBlocker() {
    ProductionMigrationBootGuardReleaseFacts facts = normalFacts();
    CHECK_TRUE(productionMigrationBootGuardReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::Released);
    CHECK_TRUE(productionMigrationLegacyBootHandoffReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::Released);

    facts.bootstrap_path_observed = true;
    CHECK_TRUE(productionMigrationBootGuardReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::Released);
    CHECK_TRUE(productionMigrationLegacyBootHandoffReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::InvalidState);
    facts.operation_active = true;
    CHECK_TRUE(productionMigrationLegacyBootHandoffReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::Busy);
    facts = normalFacts();

    facts.implementation_available = false;
    CHECK_TRUE(productionMigrationBootGuardReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::InvalidState);
    facts = normalFacts();

    facts.operation_active = true;
    CHECK_TRUE(productionMigrationBootGuardReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::Busy);
    facts = normalFacts();
    facts.service_start_working_set_busy = true;
    CHECK_TRUE(productionMigrationBootGuardReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::Busy);
    facts = normalFacts();
    facts.authenticated_install_working_set_busy = true;
    CHECK_TRUE(productionMigrationBootGuardReleaseDecision(facts) ==
               ProductionMigrationBootGuardReleaseStatus::Busy);

    ProductionMigrationBootGuardReleaseFacts invalid[] = {
        normalFacts(), normalFacts(), normalFacts(), normalFacts(),
        normalFacts(), normalFacts(), normalFacts(), normalFacts(),
        normalFacts(), normalFacts(), normalFacts(), normalFacts(),
    };
    invalid[0].normal_ready = false;
    invalid[1].maintenance_ready = true;
    invalid[2].rescue_service_ready = true;
    invalid[3].rescue_service_started = true;
    invalid[4].authenticated_install_started = true;
    invalid[5].v5_root_observation_outstanding = true;
    invalid[6].pre_tls_evidence_active = true;
    invalid[7].operational_install_evidence_active = true;
    invalid[8].ota_observation_workspace_bound = true;
    invalid[9].quarantined = true;
    invalid[10].final_boot_decision_valid = false;
    invalid[11].maintenance_ready = true;
    invalid[11].normal_ready = false;
    for (const ProductionMigrationBootGuardReleaseFacts &candidate : invalid) {
        CHECK_TRUE(productionMigrationBootGuardReleaseDecision(candidate) ==
                   ProductionMigrationBootGuardReleaseStatus::InvalidState);
    }
    return true;
}

bool testReleaseBeforeBeginIsInvalidAndDoesNotConsumeOwner() {
    productionMigrationBootGuardResetAllocationTesting();
    ProductionMigrationBootGuard guard;
    ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
        productionMigrationBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.allocation_attempts == 0U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    ProductionMigrationLegacyBootHandoffReceipt before_ota =
        guard.releaseLegacyBootDecisionBeforeOta();
    CHECK_TRUE(before_ota.status() ==
               ProductionMigrationBootGuardReleaseStatus::InvalidState);
    CHECK_TRUE(!before_ota.released());
    CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
               ProductionMigrationBootGuardReleaseStatus::InvalidState);
#if RANGELINK_OTA_IMAGE_ROLE == 2
    ProductionMigrationBootGuardReleaseFacts facts = normalFacts();
    facts.normal_ready = false;
    facts.maintenance_ready = true;
    facts.rescue_service_ready = true;
    facts.final_boot_decision_valid = false;
#else
    const ProductionMigrationBootGuardReleaseFacts facts = normalFacts();
#endif
    CHECK_TRUE(guard.beginReleaseLifecycleForTesting(facts));
#if RANGELINK_OTA_IMAGE_ROLE == 2
    const ProductionMigrationLegacyBootHandoffReceipt early =
        guard.releaseLegacyBootDecisionBeforeOta();
    CHECK_TRUE(early.status() ==
               ProductionMigrationBootGuardReleaseStatus::InvalidState);
    CHECK_TRUE(!early.released());
    CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
               ProductionMigrationBootGuardReleaseStatus::InvalidState);
#else
    const ProductionMigrationLegacyBootHandoffReceipt early =
        guard.releaseLegacyBootDecisionBeforeOta();
    CHECK_TRUE(early.status() ==
               ProductionMigrationBootGuardReleaseStatus::Released);
    CHECK_TRUE(early.released());
    CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
               ProductionMigrationBootGuardReleaseStatus::AlreadyReleased);
#endif
    snapshot = productionMigrationBootGuardAllocationSnapshotForTesting();
#if RANGELINK_OTA_IMAGE_ROLE == 2
    CHECK_TRUE(snapshot.allocation_attempts == 3U);
    CHECK_TRUE(snapshot.live_allocations == 3U);
#else
    CHECK_TRUE(snapshot.allocation_attempts == 1U);
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
#endif
    return true;
}

bool testLazyRoleProjectionAndReleaseLifecycle() {
    productionMigrationBootGuardResetAllocationTesting();
    {
        ProductionMigrationBootGuard guard;
        ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
            productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.allocation_attempts == 0U);
        CHECK_TRUE(snapshot.live_bytes == 0U);

#if RANGELINK_OTA_IMAGE_ROLE == 2
        ProductionMigrationBootGuardReleaseFacts facts = normalFacts();
        facts.normal_ready = false;
        facts.maintenance_ready = true;
        facts.rescue_service_ready = true;
        facts.final_boot_decision_valid = false;
#else
        const ProductionMigrationBootGuardReleaseFacts facts = normalFacts();
#endif
        CHECK_TRUE(guard.beginReleaseLifecycleForTesting(facts));
        snapshot = productionMigrationBootGuardAllocationSnapshotForTesting();
#if RANGELINK_OTA_IMAGE_ROLE == 2
        CHECK_TRUE(snapshot.allocation_attempts == 3U);
        CHECK_TRUE(snapshot.successful_allocations == 3U);
        CHECK_TRUE(snapshot.live_allocations == 3U);
        CHECK_TRUE(snapshot.live_bytes ==
                   kOwnedBytes + kRole2ServiceStartBytes + kRole2InstallBytes);
        CHECK_TRUE(snapshot.peak_live_bytes == snapshot.live_bytes);
        CHECK_TRUE(guard.maintenanceReady());
        CHECK_TRUE(guard.rescueServiceReady());
        CHECK_TRUE(guard.policy().mode == MigrationBootMode::V5Maintenance);
        CHECK_TRUE(guard.protectedRoot() ==
                   Phase2Role2ProtectedRoot::V5CapsuleReadOnly);
        CHECK_TRUE(!guard.healthy());
        const ProductionMigrationLegacyBootHandoffReceipt early =
            guard.releaseLegacyBootDecisionBeforeOta();
        CHECK_TRUE(early.status() ==
                   ProductionMigrationBootGuardReleaseStatus::InvalidState);
        CHECK_TRUE(!early.released());
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionMigrationBootGuardReleaseStatus::InvalidState);
#else
        CHECK_TRUE(snapshot.allocation_attempts == 1U);
        CHECK_TRUE(snapshot.successful_allocations == 1U);
        CHECK_TRUE(snapshot.live_allocations == 1U);
        CHECK_TRUE(snapshot.live_bytes == kOwnedBytes);
        CHECK_TRUE(snapshot.peak_live_bytes == kOwnedBytes);
        CHECK_TRUE(guard.healthy());
        CHECK_TRUE(!guard.maintenanceReady());
        CHECK_TRUE(guard.status() == PlatformMigrationStatus::LegacyAllowed);
        CHECK_TRUE(guard.policy().mode == MigrationBootMode::LegacyV4);
        CHECK_TRUE(guard.protectedRoot() ==
                   Phase2Role2ProtectedRoot::LegacyV4);
        ProductionMigrationLegacyBootHandoffReceipt early =
            guard.releaseLegacyBootDecisionBeforeOta();
        CHECK_TRUE(early.status() ==
                   ProductionMigrationBootGuardReleaseStatus::Released);
        CHECK_TRUE(early.released());
        ProductionMigrationLegacyBootHandoffReceipt retained(
            std::move(early));
        CHECK_TRUE(!early.released());
        CHECK_TRUE(early.status() ==
                   ProductionMigrationBootGuardReleaseStatus::InvalidState);
        CHECK_TRUE(retained.released());
        CHECK_TRUE(retained.status() ==
                   ProductionMigrationBootGuardReleaseStatus::Released);
        snapshot = productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.releases == 1U);
        CHECK_TRUE(snapshot.live_allocations == 0U);
        CHECK_TRUE(snapshot.live_bytes == 0U);
        CHECK_TRUE(snapshot.last_release_size == kOwnedBytes);
        CHECK_TRUE(snapshot.last_release_zeroized);
        CHECK_TRUE(snapshot.all_releases_zeroized);
        CHECK_TRUE(!guard.healthy());
        CHECK_TRUE(!guard.maintenanceReady());
        CHECK_TRUE(!guard.rescueServiceReady());
        CHECK_TRUE(!guard.readyForAuthenticatedInstall());
        CHECK_TRUE(guard.quarantined());
        CHECK_TRUE(!guard.featureActivationAllowed());
        CHECK_TRUE(guard.status() == PlatformMigrationStatus::ResourceLimit);
        CHECK_TRUE(guard.policy().mode == MigrationBootMode::Quarantined);
        CHECK_TRUE(guard.protectedRoot() ==
                   Phase2Role2ProtectedRoot::Unavailable);
        const ProductionMigrationLegacyBootHandoffReceipt repeated =
            guard.releaseLegacyBootDecisionBeforeOta();
        CHECK_TRUE(repeated.status() ==
                   ProductionMigrationBootGuardReleaseStatus::AlreadyReleased);
        CHECK_TRUE(!repeated.released());
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionMigrationBootGuardReleaseStatus::AlreadyReleased);
#endif
    }
    const ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
        productionMigrationBootGuardAllocationSnapshotForTesting();
#if RANGELINK_OTA_IMAGE_ROLE == 2
    CHECK_TRUE(snapshot.releases == 3U);
#else
    CHECK_TRUE(snapshot.releases == 1U);
#endif
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.live_bytes == 0U);
    CHECK_TRUE(snapshot.all_releases_zeroized);
    return true;
}

bool testDoubleBeginIsAllocationFreeAndFailsClosed() {
    productionMigrationBootGuardResetAllocationTesting();
    {
        ProductionMigrationBootGuard guard;
        CHECK_TRUE(guard.beginReleaseLifecycleForTesting(normalFacts()));
        const ProductionMigrationBootGuardAllocationTestSnapshot before =
            productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(!guard.beginReleaseLifecycleForTesting(normalFacts()));
        const ProductionMigrationBootGuardAllocationTestSnapshot after =
            productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(after.allocation_attempts == before.allocation_attempts);
        CHECK_TRUE(after.successful_allocations == before.successful_allocations);
        CHECK_TRUE(after.live_bytes == before.live_bytes);
        CHECK_TRUE(!guard.healthy());
        CHECK_TRUE(guard.quarantined());
        const ProductionMigrationLegacyBootHandoffReceipt early =
            guard.releaseLegacyBootDecisionBeforeOta();
        CHECK_TRUE(early.status() ==
                   ProductionMigrationBootGuardReleaseStatus::InvalidState);
        CHECK_TRUE(!early.released());
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionMigrationBootGuardReleaseStatus::InvalidState);
    }
    const ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
        productionMigrationBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.live_bytes == 0U);
    CHECK_TRUE(snapshot.all_releases_zeroized);
    return true;
}

bool testConcreteBusyAndInvalidStatesDoNotDetach() {
#if RANGELINK_OTA_IMAGE_ROLE == 1
    ProductionMigrationBootGuardReleaseFacts busy[] = {
        normalFacts(), normalFacts(), normalFacts(),
    };
    busy[0].operation_active = true;
    busy[1].service_start_working_set_busy = true;
    busy[2].authenticated_install_working_set_busy = true;
    for (const ProductionMigrationBootGuardReleaseFacts &facts : busy) {
        productionMigrationBootGuardResetAllocationTesting();
        ProductionMigrationBootGuard guard;
        CHECK_TRUE(guard.beginReleaseLifecycleForTesting(facts));
        const ProductionMigrationLegacyBootHandoffReceipt busy_receipt =
            guard.releaseLegacyBootDecisionBeforeOta();
        CHECK_TRUE(busy_receipt.status() ==
                   ProductionMigrationBootGuardReleaseStatus::Busy);
        CHECK_TRUE(!busy_receipt.released());
        ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
            productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.live_allocations == 1U);
        CHECK_TRUE(snapshot.releases == 0U);
        CHECK_TRUE(guard.healthy());
        guard.clearReleaseBlockersForTesting();
        const ProductionMigrationLegacyBootHandoffReceipt released =
            guard.releaseLegacyBootDecisionBeforeOta();
        CHECK_TRUE(released.status() ==
                   ProductionMigrationBootGuardReleaseStatus::Released);
        CHECK_TRUE(released.released());
    }

    ProductionMigrationBootGuardReleaseFacts invalid[] = {
        normalFacts(), normalFacts(), normalFacts(), normalFacts(),
        normalFacts(), normalFacts(), normalFacts(), normalFacts(),
        normalFacts(), normalFacts(), normalFacts(), normalFacts(),
    };
    invalid[0].normal_ready = false;
    invalid[1].maintenance_ready = true;
    invalid[2].rescue_service_ready = true;
    invalid[3].rescue_service_started = true;
    invalid[4].authenticated_install_started = true;
    invalid[5].v5_root_observation_outstanding = true;
    invalid[6].pre_tls_evidence_active = true;
    invalid[7].operational_install_evidence_active = true;
    invalid[8].ota_observation_workspace_bound = true;
    invalid[9].quarantined = true;
    invalid[10].final_boot_decision_valid = false;
    invalid[11].bootstrap_path_observed = true;
    for (const ProductionMigrationBootGuardReleaseFacts &facts : invalid) {
        productionMigrationBootGuardResetAllocationTesting();
        {
            ProductionMigrationBootGuard guard;
            CHECK_TRUE(guard.beginReleaseLifecycleForTesting(facts));
            const ProductionMigrationLegacyBootHandoffReceipt early =
                guard.releaseLegacyBootDecisionBeforeOta();
            CHECK_TRUE(early.status() ==
                       ProductionMigrationBootGuardReleaseStatus::InvalidState);
            CHECK_TRUE(!early.released());
            const ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
                productionMigrationBootGuardAllocationSnapshotForTesting();
            CHECK_TRUE(snapshot.live_allocations == 1U);
            CHECK_TRUE(snapshot.releases == 0U);
        }
        const ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
            productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.live_allocations == 0U);
        CHECK_TRUE(snapshot.releases == 1U);
        CHECK_TRUE(snapshot.all_releases_zeroized);
    }
#endif
    return true;
}

bool testAllocationFailureIsLatchedAndLeakFree() {
#if RANGELINK_OTA_IMAGE_ROLE == 2
    constexpr size_t kMaximumAttempt = 3U;
#else
    constexpr size_t kMaximumAttempt = 1U;
#endif
    for (size_t failure_attempt = 1U;
         failure_attempt <= kMaximumAttempt; ++failure_attempt) {
        productionMigrationBootGuardResetAllocationTesting();
        productionMigrationBootGuardSetAllocationFailureAttemptForTesting(
            failure_attempt);
        {
            ProductionMigrationBootGuard guard;
            CHECK_TRUE(!guard.beginReleaseLifecycleForTesting(normalFacts()));
            CHECK_TRUE(!guard.beginReleaseLifecycleForTesting(normalFacts()));
            const ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
                productionMigrationBootGuardAllocationSnapshotForTesting();
            CHECK_TRUE(snapshot.live_allocations == 0U);
            CHECK_TRUE(snapshot.live_bytes == 0U);
            CHECK_TRUE(snapshot.all_releases_zeroized);
            CHECK_TRUE(guard.status() == PlatformMigrationStatus::ResourceLimit);
            CHECK_TRUE(guard.quarantined());
            const ProductionMigrationLegacyBootHandoffReceipt early =
                guard.releaseLegacyBootDecisionBeforeOta();
            CHECK_TRUE(early.status() ==
                       ProductionMigrationBootGuardReleaseStatus::InvalidState);
            CHECK_TRUE(!early.released());
            CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                       ProductionMigrationBootGuardReleaseStatus::InvalidState);
        }
        const ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
            productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.live_allocations == 0U);
        CHECK_TRUE(snapshot.live_bytes == 0U);
        CHECK_TRUE(snapshot.all_releases_zeroized);
    }
    productionMigrationBootGuardResetAllocationTesting();
    return true;
}

bool testPristineBootstrapUsesOnlyLateRelease() {
#if RANGELINK_OTA_IMAGE_ROLE == 1
    productionMigrationBootGuardResetAllocationTesting();
    {
        ProductionMigrationBootGuardReleaseFacts facts = normalFacts();
        facts.bootstrap_path_observed = true;
        ProductionMigrationBootGuard guard;
        CHECK_TRUE(guard.beginReleaseLifecycleForTesting(facts));
        const ProductionMigrationLegacyBootHandoffReceipt early =
            guard.releaseLegacyBootDecisionBeforeOta();
        CHECK_TRUE(early.status() ==
                   ProductionMigrationBootGuardReleaseStatus::InvalidState);
        CHECK_TRUE(!early.released());
        ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
            productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.live_allocations == 1U);
        CHECK_TRUE(snapshot.live_bytes == kOwnedBytes);
        CHECK_TRUE(snapshot.releases == 0U);
        CHECK_TRUE(guard.releaseAfterNormalRuntimeHandoff() ==
                   ProductionMigrationBootGuardReleaseStatus::Released);
        snapshot = productionMigrationBootGuardAllocationSnapshotForTesting();
        CHECK_TRUE(snapshot.live_allocations == 0U);
        CHECK_TRUE(snapshot.live_bytes == 0U);
        CHECK_TRUE(snapshot.releases == 1U);
        CHECK_TRUE(snapshot.all_releases_zeroized);
    }
#endif
    return true;
}

bool testConcurrentEarlyHandoffHasOneReceiptAndOneRelease() {
#if RANGELINK_OTA_IMAGE_ROLE == 1
    productionMigrationBootGuardResetAllocationTesting();
    ProductionMigrationBootGuard guard;
    CHECK_TRUE(guard.beginReleaseLifecycleForTesting(normalFacts()));

    std::atomic<bool> start{false};
    ProductionMigrationLegacyBootHandoffReceipt first;
    ProductionMigrationLegacyBootHandoffReceipt second;
    std::thread first_thread([&]() {
        while (!start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        first = guard.releaseLegacyBootDecisionBeforeOta();
    });
    std::thread second_thread([&]() {
        while (!start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        second = guard.releaseLegacyBootDecisionBeforeOta();
    });
    start.store(true, std::memory_order_release);
    first_thread.join();
    second_thread.join();

    CHECK_TRUE(first.released() != second.released());
    const ProductionMigrationLegacyBootHandoffReceipt &rejected =
        first.released() ? second : first;
    CHECK_TRUE(rejected.status() ==
                   ProductionMigrationBootGuardReleaseStatus::Busy ||
               rejected.status() ==
                   ProductionMigrationBootGuardReleaseStatus::AlreadyReleased);
    CHECK_TRUE(!rejected.released());
    const ProductionMigrationBootGuardAllocationTestSnapshot snapshot =
        productionMigrationBootGuardAllocationSnapshotForTesting();
    CHECK_TRUE(snapshot.releases == 1U);
    CHECK_TRUE(snapshot.live_allocations == 0U);
    CHECK_TRUE(snapshot.live_bytes == 0U);
    CHECK_TRUE(snapshot.all_releases_zeroized);
#endif
    return true;
}

} // namespace

int main() {
    const bool ok = testPureReleasePolicyCoversEveryBlocker() &&
        testReleaseBeforeBeginIsInvalidAndDoesNotConsumeOwner() &&
        testLazyRoleProjectionAndReleaseLifecycle() &&
        testDoubleBeginIsAllocationFreeAndFailsClosed() &&
        testConcreteBusyAndInvalidStatesDoNotDetach() &&
        testAllocationFailureIsLatchedAndLeakFree() &&
        testPristineBootstrapUsesOnlyLateRelease() &&
        testConcurrentEarlyHandoffHasOneReceiptAndOneRelease();
    if (!ok || g_failures != 0) return 1;
    printf("platform migration release lifecycle: PASS (role=%d, 8 tests)\n",
           RANGELINK_OTA_IMAGE_ROLE);
    return 0;
}
