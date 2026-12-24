#pragma once

#if defined(ARDUINO_ARCH_ESP32) && \
    defined(RANGELINK_OTA_IMAGE_ROLE) && RANGELINK_OTA_IMAGE_ROLE == 1

#include <stdint.h>

#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/trusted_role1_migration_plan.h"

namespace rangelink {
namespace production {

class AtomicOtaJournalStore;
class BoardBleApplication;
class EspProtectedNvsStore;
class ProductionBleGattServer;
class ProductionEpochClock;
class ProductionLanBridge;
class ProductionOtaBootGuard;
class ProductionUwbRadio;
class WifiProvisioningRecovery;

// This value is a local boot/runtime decision.  It is deliberately distinct
// from the externally consumed production_main RuntimeGate numbering.
enum class ProductionRole1MigrationSubsystemMode : uint8_t {
    Uninitialized = 0,
    NoCampaign,
    NormalRuntimeAllowed,
    StickyResumeOnly,
    CutoverParking,
    RecoveryRequired,
    ResourceLimit,
    Quarantined,
    RescueValidationWritePreflightRequired,
};

enum class ProductionRole1MigrationStickyReason : uint8_t {
    None = 0,
    TransportCampaign,
    RescueValidationWriteRetry,
};

struct ProductionRole1MigrationSubsystemBootResult {
    ProductionRole1MigrationSubsystemMode mode;
    uint8_t boot_status;
    uint8_t transport_status;
    uint8_t plan_status;
    uint8_t transport_stage;
    bool campaign_present;
    bool transport_attached;
    ProductionRole1MigrationStickyReason sticky_reason;
};

// Heap-backed composition root for the complete Role-1 migration path.  The
// public object is pointer-sized so no continuation state, journal record or
// transport arena is placed in static DRAM.  The normal LAN bridge retains the
// sole 8 KiB wire workspace; boot reconciliation borrows the caller's sole
// AtomicPersistentStore scratch lease and never allocates a second 20 KiB
// image arena.
class ProductionRole1MigrationSubsystem final
    : private Role1RescueValidationBootRetryIssuer {
public:
    ProductionRole1MigrationSubsystem();
    ~ProductionRole1MigrationSubsystem();
    ProductionRole1MigrationSubsystem(
        const ProductionRole1MigrationSubsystem &) = delete;
    ProductionRole1MigrationSubsystem &operator=(
        const ProductionRole1MigrationSubsystem &) = delete;

    // Called after protected NVS and the v4 root are loaded, but before an
    // offline application probe, normal writer, radio or listener is started.
    // It opens the encrypted transport WAL and completes the PreFreezeIntent
    // old-root/frozen-root 2PC recovery with a temporary transport-service
    // owner.  No network listener is created by this call.
    bool beginEarly(
        PersistentState &state,
        AtomicPersistentStore &state_store,
        EspProtectedNvsStore &protected_store,
        AtomicOtaJournalStore &ota_journal_store,
        ProductionLanBridge &lan,
        BoardBleApplication &application,
        ProductionBleGattServer &ble,
        ProductionUwbRadio &uwb,
        ProductionEpochClock &epoch_clock,
        WifiProvisioningRecovery &wifi
    );

    // One-shot protected-request route.  This must run immediately after
    // beginEarly and before any application bind, Wi-Fi driver, BLE or UWB
    // offline probe.  A recovered request consumes its fresh physical-media
    // permit and enters CutoverParking without invoking the older Consumed
    // live-root verifier.  An empty request store leaves the same adapter owner
    // initialized for authenticated live ingress later in this boot.
    bool preflightCutoverRecovery(
        AtomicPersistentStore::ScratchLease &scratch
    );

    // Resolves the independent direct-maintenance receipt admission after
    // downstream stores are classified, but still before any offline
    // application/RF probe or network mutation.
    bool preflightMaintenanceReceiptRecovery();

    // One-shot, read-only phase-12 classifier.  Call immediately after the
    // cutover preflight and before application bind, offline BLE/UWB probes,
    // Wi-Fi, AP, or any listener.  A true return means either no phase-12
    // record exists or an exact candidate was retained; inspect
    // rescueValidationWritePreflightRequired() to distinguish them.
    bool preflightRescueValidationWriteRecovery(
        AtomicPersistentStore::ScratchLease &scratch
    );

    bool rescueValidationWritePreflightRequired() const;

    // Consumes no raw boolean.  The same process-lifetime OTA guard must hold
    // a fresh typed ContinueRescueValidationWrite terminal for the exact
    // journal snapshot retained above.  Only then is the private migration
    // transport attached and StickyResumeOnly entered.
    bool authorizeRescueValidationWriteRetry(
        ProductionOtaBootGuard &guard
    );

    // One-shot INTERNAL-RAM handoff.  It is valid only after cutover routing
    // or the authoritative Role-1 boot decision has completed, and before any
    // Wi-Fi/BLE/UWB/LAN owner starts.  Phase-12 retains a separate narrow
    // fresh-record set for its later authenticated consume callback.
    bool releaseBootWorkingSetBeforeNetwork();

    // Must precede ProductionMigrationBootGuard and ProductionOtaBootGuard.
    // When a fresh RescueParked terminal proof is required, this method makes
    // the physical observation, raw receipt, one-shot verified proof and exact
    // authority-referenced capsule evidence and consumes them in this call.
    ProductionRole1MigrationSubsystemBootResult reconcileBoot(
        AtomicPersistentStore::ScratchLease &scratch,
        OtaLocalHealth local_health
    );

    bool normalRuntimeEligible() const;
    bool stickyResumeRequired() const;
    ProductionRole1MigrationStickyReason stickyReason() const;
    bool campaignPresent() const;
    bool normalWritersPermanentlyLatched() const;

    // A recovered or freshly ACKed operational-cutover request runs with no
    // normal network/radio plane.  Teardown releases the bridge-owned 8 KiB
    // arena before advance borrows the sole 20 KiB state-store scratch.
    bool cutoverParkingMaintenanceRequired() const;
    bool cutoverParkingAdvanceRequired() const;
    bool prepareCutoverParkingAdvance();
    bool advanceCutoverParking(
        AtomicPersistentStore::ScratchLease &scratch
    );

    // Sticky mode starts only the already-attached migration.resume listener.
    // The caller owns stored-STA association and trusted epoch synchronization.
    bool beginStickyLan();

    bool restartRequested() const;
    // Synchronously quiesces BLE/UWB, discards transient sessions/telemetry,
    // closes TLS/listener state and confirms the migration transport shutdown.
    // A true return is the sole authorization for production_main to scrub the
    // decoded root, shut Wi-Fi down and call esp_restart().
    bool prepareSafeRestart();

    ProductionRole1MigrationSubsystemMode mode() const;
    const ProductionRole1MigrationSubsystemBootResult &bootResult() const;

private:
    static bool releaseRescueValidationBootGuard(
        ProductionOtaBootGuard &guard
    );

    bool consumeRescueValidationBootRetryAuthorization(
        const void *guard_identity,
        uint64_t authorization_serial,
        uint64_t boot_session_nonce,
        uint64_t journal_observation_serial,
        uint64_t journal_generation,
        const uint8_t transaction_digest[32]
    ) override;

    struct Impl;
    Impl *impl_;
};

} // namespace production
} // namespace rangelink

#endif
