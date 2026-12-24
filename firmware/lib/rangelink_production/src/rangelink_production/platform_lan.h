#pragma once

#if defined(ARDUINO_ARCH_ESP32)

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/ble_application.h"
#include "rangelink_production/controller_rotation.h"
#include "rangelink_production/owner_recovery.h"
#include "rangelink_production/lan_receipt_journal.h"
#include "rangelink_production/pairing.h"
#include "rangelink_production/platform_role1_migration_transport.h"
#include "rangelink_production/role1_cutover_parking_ingress.h"
#include "rangelink_production/platform_uwb.h"
#include "rangelink_production/wifi_power_policy.h"

namespace rangelink {
namespace production {

constexpr uint16_t kProductionLanPort = 51837;
class ProductionEpochClock;

// Boot-only, non-network evidence seam for resolving a retained direct
// maintenance admission before any application probe, radio, Wi-Fi mutation,
// or listener may start.  It exposes only exact downstream presence/commit
// facts; it grants no transport or writer capability.
class Role1MaintenanceReceiptRecoveryEvidence {
public:
    virtual ~Role1MaintenanceReceiptRecoveryEvidence() {}
    virtual bool crossImageMaintenancePresent() const = 0;
    virtual bool migrationOpenJournalAbsent() const = 0;
    virtual bool migrationOpenCommitEvidence(
        const LanMaintenanceAdmission &admission,
        uint8_t image_hash[32]
    ) const = 0;
    virtual bool migrationCutoverDownstreamAnchor(
        bool &present,
        uint8_t image_hash[32]
    ) const = 0;
    virtual bool migrationCutoverCommitEvidence(
        const LanMaintenanceAdmission &admission,
        uint8_t image_hash[32]
    ) const = 0;
};

// Single-client, nonblocking TLS 1.2 LAN bridge. All state mutations occur
// from loop(), which must run on the same owner task as BoardBleApplication.
class ProductionLanBridge {
public:
    ProductionLanBridge();
    ~ProductionLanBridge();
    bool attachWifiPowerPolicy(WifiPowerPolicy &policy);

    // Loads and reconciles the receipt WAL without opening discovery, a
    // socket, or an application callback.  A false result permanently fences
    // every begin path in this boot.
    bool preflightMaintenanceReceiptRecovery(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store,
        LanReceiptJournalBlobStore &receipt_store,
        const Role1MaintenanceReceiptRecoveryEvidence &evidence
    );

    bool begin(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store,
        LanReceiptJournalBlobStore &receipt_store,
        BoardBleApplication &application,
        PairingClaimController &pairing_claim,
        RangingAuthorizationTerminator &ranging_terminator
    );
    // Attaches the boot-reconciled controller journal before begin(). The
    // bridge may advance only the inactive A/B journal. A durable Committed
    // record requests a clean reboot; boot reconciliation atomically changes
    // the v4 authority and finalizes retirement before listeners reopen.
    bool attachControllerRotation(
        ControllerRotationBlobStore &store,
        ControllerRotationRecord &record,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    bool attachOwnerRecovery(
        OwnerRecoveryBlobStore &store,
        OwnerRecoveryRecord &record,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    bool attachTlsIdentityRotation(
        TlsIdentityRotationBlobStore &rotation_store,
        TlsIdentityCredentialBlobStore &credential_store,
        TlsIdentityRotationRecord &record,
        uint8_t *rotation_workspace,
        size_t rotation_workspace_capacity
    );
    // Called only after the release-measured physical gesture and after BLE/UWB
    // authorization has been synchronously stopped. It durably opens one
    // bounded TLS recovery window; reboot or timeout destroys its nonce.
    bool openOwnerRecoveryWindow(uint64_t monotonic_ms, uint64_t duration_ms);
    // Must be called before begin()/beginStickyRole1Migration().  The normal
    // writer and migration service then share one exclusive 8 KiB wire arena.
    bool attachRole1MigrationTransport(
        ProductionRole1MigrationLanTransport &transport
    );
    // Optional role-1-only post-migration seam.  It must be attached before
    // the listener starts; the normal bridge rejects migration.cutover when
    // this exact owner is absent.
    bool attachRole1CutoverParkingIngress(
        Role1CutoverParkingAuthenticatedIngress &ingress
    );
    // Sticky boot exposes only TLS + migration.resume.  It starts no normal
    // Hello/application/telemetry path and requires no BLE application owner.
    bool beginStickyRole1Migration(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store
    );
    void stop();
#if defined(RANGELINK_INTEGRATION)
    // TEST ONLY: after BLE/UWB and this listener stop, release the idle LAN
    // owner for physical Wi-Fi setup. Attached production maintenance/rotation
    // owners forbid this operation. A fresh receipt preflight is required
    // before begin(); the BLE terminator is rebound before storage is freed.
    bool releaseIntegrationWifiSetupResources();
#endif
    void loop(
        uint64_t monotonic_ms,
        uint64_t epoch_ms,
        ProductionEpochClock *trusted_clock = nullptr);
    void observeUwbEvent(const ProductionUwbEvent &event);

    bool running() const;
    bool ready() const;
    bool authenticated() const;
    bool healthy() const;
    bool faulted() const;
    bool role1MigrationRestartRequested() const;
    bool controllerRotationRestartRequested() const;
    bool ownerRecoveryRestartRequested() const;
    bool tlsIdentityRotationRestartRequested() const;
    bool ownerRecoveryWindowActive() const;

    bool role1CutoverParkingAuthenticatedBindingLive(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const;
    bool enterRole1CutoverParkingBoundary(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &campaign_operation_id
    );
    // Teardown order is strict: stop(), detach while the bridge-owned arena is
    // still alive, destroy the migration transport/service, then release the
    // bridge arena.  No normal runtime may be reopened afterward.
    bool detachRole1MigrationTransportForCutover();
    bool releaseRole1CutoverParkingResources();

    // LAN half of the composite writer barrier.  The runtime owner combines
    // these with BLE/UWB quiescence before continuation freeze succeeds.
    bool role1MigrationNormalAuthenticatedBindingLive(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const;
    bool enterRole1MigrationV4ReservationBoundary(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    );
    // Sticky boot pre-latches the immutable v4 boundary before accepting a
    // socket.  After migration.resume is authenticated, this one-shot method
    // binds that exact journal-derived session and attempt without reopening
    // the normal writer or mutating v4.
    bool bindStickyRole1MigrationSession(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    );
    bool freezeRole1MigrationNormalLanWriter(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    );
    bool revalidateRole1MigrationLanSession(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) const;
    void finishRole1MigrationLanSession(
        const core::RequestId &operation_id,
        bool keep_frozen
    );

private:
    struct Impl;
    bool ensureOwner();
    Impl *impl_;
};

} // namespace production
} // namespace rangelink

#endif
