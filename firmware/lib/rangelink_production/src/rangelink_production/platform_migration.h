#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

enum class PlatformMigrationStatus : uint8_t {
    Ok = 0,
    LegacyAllowed,
    MaintenanceOnly,
    ActiveRuntimeUnavailable,
    LifecycleFailure,
    AuthorityFailure,
    CapsuleFailure,
    OperationalIntentFailure,
    EvidenceFailure,
    ResourceLimit,
    Quarantined,
    // Both lifecycle and authority A/B roots are exactly empty.  This is a
    // local compatibility-bootstrap condition, never permission to start the
    // legacy runtime from absent media.
    BootstrapRequired,
};

// The migration guard is process-lifetime only while it can still authorize
// boot or Role-2 maintenance. Normal Role-1 runtime performs one explicit,
// irreversible ownership handoff after consuming the exact final boot
// decision. Maintenance and every outstanding evidence/operation state keep
// the owner resident.
enum class ProductionMigrationBootGuardReleaseStatus : uint8_t {
    Released = 0,
    AlreadyReleased,
    Busy,
    InvalidState,
};

// Move-only evidence that the non-bootstrap Role-1 LegacyV4 decision was
// consumed and the migration owner was scrubbed before the OTA guard began.
// A default, moved-from, rejected or repeated handoff is never released.
class ProductionMigrationLegacyBootHandoffReceipt final {
public:
    ProductionMigrationLegacyBootHandoffReceipt()
        : status_(ProductionMigrationBootGuardReleaseStatus::InvalidState),
          issued_(false) {}
    ~ProductionMigrationLegacyBootHandoffReceipt() { clear(); }

    ProductionMigrationLegacyBootHandoffReceipt(
        const ProductionMigrationLegacyBootHandoffReceipt &) = delete;
    ProductionMigrationLegacyBootHandoffReceipt &operator=(
        const ProductionMigrationLegacyBootHandoffReceipt &) = delete;

    ProductionMigrationLegacyBootHandoffReceipt(
        ProductionMigrationLegacyBootHandoffReceipt &&other
    ) noexcept
        : status_(other.status_), issued_(other.issued_) {
        other.clear();
    }
    ProductionMigrationLegacyBootHandoffReceipt &operator=(
        ProductionMigrationLegacyBootHandoffReceipt &&other
    ) noexcept {
        if (this != &other) {
            clear();
            status_ = other.status_;
            issued_ = other.issued_;
            other.clear();
        }
        return *this;
    }

    ProductionMigrationBootGuardReleaseStatus status() const {
        return status_;
    }
    bool released() const {
        return issued_ &&
            status_ == ProductionMigrationBootGuardReleaseStatus::Released;
    }

    void clear() {
        status_ = ProductionMigrationBootGuardReleaseStatus::InvalidState;
        issued_ = false;
    }

private:
    explicit ProductionMigrationLegacyBootHandoffReceipt(
        ProductionMigrationBootGuardReleaseStatus status,
        bool issued
    ) : status_(status), issued_(issued) {}

    ProductionMigrationBootGuardReleaseStatus status_;
    bool issued_;

    friend class ProductionMigrationBootGuard;
};

struct ProductionMigrationBootGuardReleaseFacts {
    bool implementation_available;
    // Latched forever after the pristine empty-root path is observed. The
    // before-OTA handoff must reject it even after the bounded second begin;
    // only the later normal-runtime handoff may release that graph.
    bool bootstrap_path_observed;
    bool operation_active;
    bool service_start_working_set_busy;
    bool authenticated_install_working_set_busy;
    bool normal_ready;
    bool maintenance_ready;
    bool rescue_service_ready;
    bool rescue_service_started;
    bool authenticated_install_started;
    bool v5_root_observation_outstanding;
    bool pre_tls_evidence_active;
    bool operational_install_evidence_active;
    bool ota_observation_workspace_bound;
    bool quarantined;
    // Exact LegacyAllowed + LegacyV4 policy + LegacyV4 protected-root tuple.
    // A Released result is the one-way consumption of this decision.
    bool final_boot_decision_valid;
};

inline ProductionMigrationBootGuardReleaseStatus
productionMigrationBootGuardReleaseDecision(
    const ProductionMigrationBootGuardReleaseFacts &facts
) {
    if (!facts.implementation_available) {
        // AlreadyReleased is an ownership-state result, not a fact that can be
        // inferred from a null pimpl: a never-begun or failed begin is invalid
        // and must remain begin-capable only when its begin latch is fresh.
        return ProductionMigrationBootGuardReleaseStatus::InvalidState;
    }
    if (facts.operation_active || facts.service_start_working_set_busy ||
        facts.authenticated_install_working_set_busy) {
        return ProductionMigrationBootGuardReleaseStatus::Busy;
    }
    return facts.normal_ready && !facts.maintenance_ready &&
            !facts.rescue_service_ready && !facts.rescue_service_started &&
            !facts.authenticated_install_started &&
            !facts.v5_root_observation_outstanding &&
            !facts.pre_tls_evidence_active &&
            !facts.operational_install_evidence_active &&
            !facts.ota_observation_workspace_bound && !facts.quarantined &&
            facts.final_boot_decision_valid
        ? ProductionMigrationBootGuardReleaseStatus::Released
        : ProductionMigrationBootGuardReleaseStatus::InvalidState;
}

inline ProductionMigrationBootGuardReleaseStatus
productionMigrationLegacyBootHandoffReleaseDecision(
    const ProductionMigrationBootGuardReleaseFacts &facts
) {
    const ProductionMigrationBootGuardReleaseStatus terminal =
        productionMigrationBootGuardReleaseDecision(facts);
    if (terminal == ProductionMigrationBootGuardReleaseStatus::Released &&
        facts.bootstrap_path_observed) {
        return ProductionMigrationBootGuardReleaseStatus::InvalidState;
    }
    return terminal;
}

#if defined(RANGELINK_NATIVE_TESTING)
struct ProductionMigrationBootGuardAllocationTestSnapshot {
    size_t allocation_attempts;
    size_t successful_allocations;
    size_t releases;
    size_t live_allocations;
    size_t live_bytes;
    size_t peak_live_bytes;
    size_t last_allocation_size;
    size_t last_allocation_alignment;
    size_t last_release_size;
    bool last_release_zeroized;
    bool all_releases_zeroized;
};

void productionMigrationBootGuardResetAllocationTesting();
void productionMigrationBootGuardSetAllocationFailureAttemptForTesting(
    size_t attempt
);
ProductionMigrationBootGuardAllocationTestSnapshot
productionMigrationBootGuardAllocationSnapshotForTesting();
#endif

} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32)

#include "rangelink_production/migration_authority.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/ota_journal.h"

namespace rangelink {
namespace production {

struct HardwareSecurityStatus;
class WifiProvisioningRecovery;
class ProductionBleGattServer;
class ProductionUwbRadio;
class ProductionLanBridge;
class ProductionRescueOtaCoordinator;
class RescueOtaManifestAuthorization;
struct RescueTransportAuthenticatedInstallContext;
struct RescueOtaRuntimeObservation;
class V5ProtectedRootObservation;
class EspOtaCoordinatorPlatform;
class ProductionOtaBootGuard;

class RescueAuthenticatedRuntimeObservationSink {
public:
    virtual ~RescueAuthenticatedRuntimeObservationSink() {}
    // Replaces the pre-TLS observation with the exact post-auth authority
    // observation immediately before the installer performs its live flash
    // reread.  Implementations must copy the value and expose no raw pointer.
    virtual bool replaceForAuthenticatedInstall(
        const RescueOtaRuntimeObservation &observation
    ) = 0;
};

// Opaque same-instance callback retained by ProductionMigrationBootGuard.
// The role-2 service owns the sole scratch lease, but it cannot mint or copy
// authority tokens.  After TLS challenge authentication it lends that lease
// back for one synchronous fresh-load -> permit -> journal-begin call frame.
class RescueMaintenanceAuthorityContinuation {
public:
    virtual ~RescueMaintenanceAuthorityContinuation() {}
    virtual bool readyForAuthenticatedInstall() const = 0;
    virtual RescueOtaSessionStatus beginAuthenticatedInstall(
        ProductionRescueOtaCoordinator &coordinator,
        uint64_t client_id,
        RescueOtaManifestAuthorization &authorization,
        const RescueTransportAuthenticatedInstallContext &transport_context,
        RescueAuthenticatedRuntimeObservationSink &runtime_observation_sink,
        AtomicPersistentStore::ScratchLease &scratch_lease,
        uint64_t now_ms
    ) = 0;
    virtual void abortAuthenticatedInstall() = 0;
};

// Same-frame handoff boundary: the boot guard retains all authority/lifecycle
// stores and mints the opaque admission, while the role-2 service owner must
// consume it and move-own the sole scratch lease before returning success.
// There is no raw admission getter or nullable authority bypass.
class RescueMaintenanceServiceStartSink {
public:
    virtual ~RescueMaintenanceServiceStartSink() {}
    virtual bool consumeAdmissionAndStart(
        RescueOtaSessionAdmission &admission,
        const RescueOtaSessionBinding &binding,
        const RescueOtaRuntimeObservation &runtime_observation,
        const PersistentProvisioning &provisioning,
        AtomicPersistentStore::ScratchLease &&scratch_lease,
        RescueMaintenanceAuthorityContinuation &authority_continuation,
        uint64_t now_ms
    ) = 0;
};

class EspMigrationEvidenceVerifier final : public MigrationEvidenceVerifier {
public:
    EspMigrationEvidenceVerifier();
    bool begin(
        AtomicOtaJournalStore &journal_store,
        const OtaJournalRecord &journal
    );
    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind receipt_kind,
        const MigrationAuthorityRecord &expected
    ) override;
    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &expected,
        OperationalInstallFreshness &freshness
    ) override;

private:
    AtomicOtaJournalStore *journal_store_;
    OtaJournalRecord journal_;
    bool ready_;
};

// Phase-2 compatibility runtime consumes typed capsule/authority/commit/
// lifecycle A/B roots.  It intentionally refuses V5Active service startup
// until all normal-service consumers use the v5 state writer.
class ProductionMigrationBootGuard final
    : public RescueMaintenanceAuthorityContinuation {
public:
    ProductionMigrationBootGuard();
    ~ProductionMigrationBootGuard();
    ProductionMigrationBootGuard(const ProductionMigrationBootGuard &) =
        delete;
    ProductionMigrationBootGuard &operator=(
        const ProductionMigrationBootGuard &) = delete;
    ProductionMigrationBootGuard(ProductionMigrationBootGuard &&) = delete;
    ProductionMigrationBootGuard &operator=(
        ProductionMigrationBootGuard &&) = delete;

    bool begin(
        PersistentState &state,
        AtomicPersistentStore &legacy_store,
        StateBlobStore &legacy_blobs,
        V5CapsuleBlobStore &capsule_blobs,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        MigrationOperationalIntentBlobStore &operational_intent_blobs,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        const OtaJournalRecord &journal,
        AtomicPersistentStore::ScratchLease &scratch_lease
    );

    PlatformMigrationStatus status() const;
    MigrationBootPolicy policy() const;
    Phase2Role2ProtectedRoot protectedRoot() const;
    bool healthy() const;
    bool maintenanceReady() const;
    // True only for an exact CUTOVER_ARMED maintenance boot whose mirrored
    // role-1 operational target envelope was freshly read and bound to the
    // loaded authority root. Other V5Maintenance modes stay network-closed.
    bool rescueServiceReady() const;
    bool startRescueMaintenanceService(
        PersistentState &state,
        const HardwareSecurityStatus &hardware,
        const OtaBootObservation &boot_observation,
        ProductionOtaBootGuard &ota_boot_guard,
        WifiProvisioningRecovery &wifi,
        AtomicPersistentStore::ScratchLease &&scratch_lease,
        RescueMaintenanceServiceStartSink &service,
        uint64_t now_ms
    );
    // Freshly re-reads the exact authority/lifecycle/capsule/running-rescue
    // tuple and decodes the referenced capsule into state.  Success issues a
    // one-use observation for the read-only v5 OTA maintenance seam.
    bool issueV5ProtectedRootObservation(
        PersistentState &state,
        AtomicPersistentStore::ScratchLease &scratch_lease,
        V5ProtectedRootObservation &output
    );
    bool readyForAuthenticatedInstall() const override;
    RescueOtaSessionStatus beginAuthenticatedInstall(
        ProductionRescueOtaCoordinator &coordinator,
        uint64_t client_id,
        RescueOtaManifestAuthorization &authorization,
        const RescueTransportAuthenticatedInstallContext &transport_context,
        RescueAuthenticatedRuntimeObservationSink &runtime_observation_sink,
        AtomicPersistentStore::ScratchLease &scratch_lease,
        uint64_t now_ms
    ) override;
    void abortAuthenticatedInstall() override;
    bool quarantined() const;
    bool featureActivationAllowed() const;

    // One-shot Role-1 normal-runtime ownership handoff. The caller must be the
    // sole owner and must have no concurrent readers; the native 32-bit claim
    // protects reentry, not arbitrary concurrent object access. Only an exact
    // consumed LegacyV4 terminal decision is releasable. Role-2 maintenance,
    // rescue service, install and evidence states always fail closed.
    ProductionMigrationBootGuardReleaseStatus
    releaseAfterNormalRuntimeHandoff();

    // Role-1-only early handoff for an exact non-bootstrap LegacyV4 decision.
    // It releases the whole migration graph before the OTA guard begins and
    // returns the sole typed receipt. Pristine-bootstrap and every Role-2
    // maintenance state are invalid; those paths retain the graph and use the
    // later releaseAfterNormalRuntimeHandoff() boundary if they become normal.
    // The caller must already be in the Role-1 subsystem's non-sticky branch,
    // is the sole owner, and must perform no guard getter/access after a
    // released receipt.
    ProductionMigrationLegacyBootHandoffReceipt
    releaseLegacyBootDecisionBeforeOta();

private:
    ProductionMigrationBootGuardReleaseStatus releaseOwnedImplementation(
        bool reject_bootstrap_path
    );
    bool consumeV5ProtectedRootObservation(
        V5ProtectedRootObservation &observation
    );

    struct Impl;
    Impl *impl_;
    // begin_state_ is a one-shot boot-attempt latch. It prevents a failed
    // pre-evidence allocation from being retried in the same boot.
    alignas(uint32_t) uint32_t begin_state_;
    alignas(uint32_t) uint32_t release_state_;

    friend class EspOtaCoordinatorPlatform;
};

} // namespace production
} // namespace rangelink

#endif

#if defined(RANGELINK_NATIVE_TESTING) && !defined(ARDUINO_ARCH_ESP32)

#include "rangelink_production/migration_authority.h"

namespace rangelink {
namespace production {

// Size-gated concrete lifecycle fixture. It uses the same allocation,
// detach/destruct/scrub/free core and the same role projection as the ESP
// object without importing an ESP runtime into native ASan/UBSan tests.
class ProductionMigrationBootGuard final {
public:
    ProductionMigrationBootGuard();
    ~ProductionMigrationBootGuard();
    ProductionMigrationBootGuard(const ProductionMigrationBootGuard &) =
        delete;
    ProductionMigrationBootGuard &operator=(
        const ProductionMigrationBootGuard &) = delete;
    ProductionMigrationBootGuard(ProductionMigrationBootGuard &&) = delete;
    ProductionMigrationBootGuard &operator=(
        ProductionMigrationBootGuard &&) = delete;

    bool beginReleaseLifecycleForTesting(
        const ProductionMigrationBootGuardReleaseFacts &facts
    );
    void clearReleaseBlockersForTesting();

    PlatformMigrationStatus status() const;
    MigrationBootPolicy policy() const;
    Phase2Role2ProtectedRoot protectedRoot() const;
    bool healthy() const;
    bool maintenanceReady() const;
    bool rescueServiceReady() const;
    bool readyForAuthenticatedInstall() const;
    bool quarantined() const;
    bool featureActivationAllowed() const;
    ProductionMigrationBootGuardReleaseStatus
    releaseAfterNormalRuntimeHandoff();
    ProductionMigrationLegacyBootHandoffReceipt
    releaseLegacyBootDecisionBeforeOta();

private:
    ProductionMigrationBootGuardReleaseStatus releaseOwnedImplementation(
        bool reject_bootstrap_path
    );
    struct Impl;
    Impl *impl_;
    alignas(uint32_t) uint32_t begin_state_;
    alignas(uint32_t) uint32_t release_state_;
};

} // namespace production
} // namespace rangelink

#endif
