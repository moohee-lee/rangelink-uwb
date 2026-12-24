#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/ota_journal.h"
#include "rangelink_production/ota_reconciliation.h"

namespace rangelink {
namespace production {

// Pure, host-testable policy seam for the only Role-2 observation cases that
// may project an invalid/erased inactive partition as explicit incomplete
// evidence.  It grants no write, selection, or runtime authority.  The caller
// must separately classify the inactive bytes as a disposable pre-write
// target: either ESP_ERR_IMAGE_INVALID or a complete, IO-clean old image whose
// content is intentionally not trusted. It is always projected as unavailable,
// never as the transaction target. IO, resource, and hash failures fail closed.
enum class PlatformOtaTargetEvidenceClass : uint8_t {
    FullImageMismatch = 0,
    DisposablePreWriteTarget,
    IoFailure,
    ResourceFailure,
    HashFailure,
    DescriptorMismatch,
};

struct PlatformV5IncompleteTargetFacts {
    bool v5_protected_root_mode;
    OtaJournalPhase phase;
    bool source_full_exact;
    bool running_is_source;
    bool boot_is_source;
    bool target_is_running;
    bool target_is_boot;
    PlatformOtaTargetEvidenceClass target_evidence_class;
    OtaPlatformImageState target_state;
};

inline bool platformAllowsV5MaintenanceIncompleteTarget(
    const PlatformV5IncompleteTargetFacts &facts
) {
    if (!facts.v5_protected_root_mode || !facts.source_full_exact ||
        !facts.running_is_source || !facts.boot_is_source ||
        facts.target_is_running || facts.target_is_boot) {
        return false;
    }
    const bool preselection_state =
        facts.target_state == OtaPlatformImageState::Valid ||
        facts.target_state == OtaPlatformImageState::Invalid ||
        facts.target_state == OtaPlatformImageState::Aborted ||
        facts.target_state == OtaPlatformImageState::Undefined;
    if (facts.target_evidence_class !=
            PlatformOtaTargetEvidenceClass::DisposablePreWriteTarget) {
        return false;
    }
    if (facts.phase == OtaJournalPhase::TargetWriteIntent) {
        return preselection_state;
    }
    if (facts.phase == OtaJournalPhase::RescueRecoveryMaintenance) {
        return facts.target_state == OtaPlatformImageState::Invalid ||
            facts.target_state == OtaPlatformImageState::Aborted;
    }
    return false;
}

// Role-1 has a distinct authority transition.  A durable rescue-validation
// write intent may survive a reset after the intent commit but before (or
// during) the inactive-slot rewrite.  Only the exact compatibility source and
// protected Source root may reach reconciliation; the inactive target remains
// content-free rewrite evidence and can never become a receipt or selection
// capability.  Keep this predicate separate from the Role-2 protected-root
// exception so neither role can accidentally inherit the other's phase.
struct PlatformRole1RescueValidationIncompleteTargetFacts {
    bool v5_protected_root_mode;
    OtaJournalPhase phase;
    OtaTransactionKind transaction_kind;
    bool source_full_exact;
    bool running_is_source;
    bool boot_is_source;
    bool target_is_running;
    bool target_is_boot;
    PlatformOtaTargetEvidenceClass target_evidence_class;
    OtaPlatformImageState target_state;
};

inline bool platformAllowsRole1RescueValidationIncompleteTarget(
    const PlatformRole1RescueValidationIncompleteTargetFacts &facts
) {
    const bool preselection_state =
        facts.target_state == OtaPlatformImageState::Valid ||
        facts.target_state == OtaPlatformImageState::Invalid ||
        facts.target_state == OtaPlatformImageState::Aborted ||
        facts.target_state == OtaPlatformImageState::Undefined;
    return !facts.v5_protected_root_mode &&
        facts.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent &&
        facts.transaction_kind == OtaTransactionKind::RescueValidation &&
        facts.source_full_exact && facts.running_is_source &&
        facts.boot_is_source && !facts.target_is_running &&
        !facts.target_is_boot && preselection_state &&
        facts.target_evidence_class ==
            PlatformOtaTargetEvidenceClass::DisposablePreWriteTarget;
}

enum class PlatformOtaBootTerminalKind : uint8_t {
    None = 0,
    NormalRuntime,
    RescueMaintenance,
    RescueValidationWrite,
};

// Releasing the boot guard is a one-way ownership handoff.  Normal runtime
// may request it only after both boot guards have supplied their final
// terminal decisions.  The Role-1 phase-12 writer uses a separate private
// friend-only entry after its typed boot authorization has been consumed on
// either the success or failure path.  Maintenance never releases this owner.
enum class ProductionOtaBootGuardReleaseMode : uint8_t {
    NormalRuntimeHandoff = 0,
    RescueValidationWriteAuthorizationConsumed,
};

enum class ProductionOtaBootGuardReleaseStatus : uint8_t {
    Released = 0,
    AlreadyReleased,
    Busy,
    InvalidState,
};

struct ProductionOtaBootGuardReleaseFacts {
    bool implementation_available;
    bool operation_active;
    bool image_read_workspace_borrowed;
    bool runtime_healthy;
    bool maintenance_ready;
    bool rescue_validation_write_ready;
    bool terminal_observation_valid;
    bool runtime_faulted;
};

// Host-testable policy shared by the two concrete teardown entries.  It is
// deliberately stricter than checking a single terminal flag: the modes are
// mutually exclusive, the terminal observation must still be present, and no
// operation or borrowed read workspace may survive the handoff.
inline ProductionOtaBootGuardReleaseStatus
productionOtaBootGuardReleaseDecision(
    const ProductionOtaBootGuardReleaseFacts &facts,
    ProductionOtaBootGuardReleaseMode mode
) {
    if (!facts.implementation_available) {
        return ProductionOtaBootGuardReleaseStatus::AlreadyReleased;
    }
    if (facts.operation_active || facts.image_read_workspace_borrowed) {
        return ProductionOtaBootGuardReleaseStatus::Busy;
    }
    if (facts.runtime_faulted || !facts.terminal_observation_valid) {
        return ProductionOtaBootGuardReleaseStatus::InvalidState;
    }
    if (mode == ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff) {
        return facts.runtime_healthy && !facts.maintenance_ready &&
                !facts.rescue_validation_write_ready
            ? ProductionOtaBootGuardReleaseStatus::Released
            : ProductionOtaBootGuardReleaseStatus::InvalidState;
    }
    return facts.rescue_validation_write_ready &&
            !facts.runtime_healthy && !facts.maintenance_ready
        ? ProductionOtaBootGuardReleaseStatus::Released
        : ProductionOtaBootGuardReleaseStatus::InvalidState;
}

// Pure routing seam for terminal coordinator results.  The Role-1 validation
// writer is intentionally disjoint from both normal runtime and generic rescue
// maintenance, and is unavailable from the Role-2 protected-root mode.
inline PlatformOtaBootTerminalKind platformOtaBootTerminalKind(
    OtaReconcileAction action,
    bool mutation_none,
    bool v5_protected_root_mode
) {
    if (!mutation_none) return PlatformOtaBootTerminalKind::None;
    if (action == OtaReconcileAction::ContinueNormalBoot) {
        return v5_protected_root_mode
            ? PlatformOtaBootTerminalKind::None
            : PlatformOtaBootTerminalKind::NormalRuntime;
    }
    if (action == OtaReconcileAction::ContinueRescueMaintenance) {
        return PlatformOtaBootTerminalKind::RescueMaintenance;
    }
    if (action == OtaReconcileAction::ContinueRescueValidationWrite) {
        return v5_protected_root_mode
            ? PlatformOtaBootTerminalKind::None
            : PlatformOtaBootTerminalKind::RescueValidationWrite;
    }
    return PlatformOtaBootTerminalKind::None;
}

#if defined(RANGELINK_NATIVE_TESTING)
struct ProductionOtaBootGuardAllocationTestSnapshot {
    size_t allocation_attempts;
    size_t successful_allocations;
    size_t releases;
    size_t live_allocations;
    size_t last_allocation_size;
    size_t last_allocation_alignment;
    bool last_release_zeroized;
};

// Exercises the exact allocation/scrub backend used by the ESP boot-guard
// pimpl without making the ESP-only pimpl type public to native tests.
void productionOtaBootGuardResetAllocationTesting();
void productionOtaBootGuardSetAllocationFailureForTesting(bool fail);
void productionOtaBootGuardSetBeginClaimPauseForTesting(bool pause);
bool productionOtaBootGuardBeginClaimObservedForTesting();
ProductionOtaBootGuardAllocationTestSnapshot
productionOtaBootGuardAllocationSnapshotForTesting();
bool productionOtaBootGuardExerciseAllocationForTesting(
    size_t bytes,
    size_t alignment
);
#endif

} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32) || defined(RANGELINK_NATIVE_TESTING)

#include "rangelink_production/legacy_ota_bridge.h"
#include "rangelink_production/ota_coordinator.h"
#include "rangelink_production/ota_image_descriptor.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/ota_factory_normalization.h"

namespace rangelink {
namespace production {

class ProductionMigrationBootGuard;
class ProductionRole1MigrationSubsystem;

// One-shot proof issued only after the migration owner has freshly re-read an
// exact CUTOVER_ARMED/LegacyForbidden authority, its referenced v5 capsule and
// the running role-2 image.  Callers cannot populate the fields or reuse a
// consumed observation.  EspOtaCoordinatorPlatform additionally re-encodes the
// supplied PersistentState and checks the complete v4 payload digest before it
// accepts this as the read-only protected root for maintenance reconciliation.
class V5ProtectedRootObservation final {
public:
    V5ProtectedRootObservation();
    ~V5ProtectedRootObservation();
    V5ProtectedRootObservation(const V5ProtectedRootObservation &) = delete;
    V5ProtectedRootObservation &operator=(
        const V5ProtectedRootObservation &) = delete;
    V5ProtectedRootObservation(V5ProtectedRootObservation &&) = delete;
    V5ProtectedRootObservation &operator=(
        V5ProtectedRootObservation &&) = delete;

    bool valid() const;

private:
    void clear();

    bool valid_;
    bool consumed_;
    ProductionMigrationBootGuard *issuer_;
    uint64_t issuer_serial_;
    MigrationPhase phase_;
    MigrationLifecycleState lifecycle_state_;
    uint64_t authority_record_generation_;
    uint8_t authority_image_sha256_[32];
    uint8_t board_id_[16];
    uint64_t board_epoch_;
    V5CapsuleReference capsule_;
    uint64_t protected_state_generation_;
    uint8_t protected_state_digest_[32];

    friend class ProductionMigrationBootGuard;
    friend class EspOtaCoordinatorPlatform;
};

enum class PlatformOtaStatus : uint8_t {
    Ok = 0,
    Idle,
    InvalidState,
    ManifestRejected,
    UnsupportedManifest,
    MaintenanceRequired,
    PartitionMismatch,
    ImageTooLarge,
    ImageInvalid,
    DescriptorMismatch,
    DigestMismatch,
    FlashFailure,
    ObservationFailure,
    JournalFailure,
    PersistenceFailure,
    RollbackFailure,
    ResourceLimit,
    Quarantined,
};

bool platformMigrationRescueImageMatches(
    const MigrationRescueIdentity &expected
);
// Same full-image/capability verification with an explicit physical OTA
// state. Role-1 boot selection requires Valid before set-boot and New after
// otadata points at the rescue target.
bool platformMigrationRescueImageMatchesState(
    const MigrationRescueIdentity &expected,
    OtaPlatformImageState expected_state
);
// Freshly verifies the exact running role-2 image and returns only the
// Secure-Boot-covered capability projection after the full flash digest and
// platform state match.  Output is cleared on failure.
bool platformBuildRunningRescueCapability(
    const MigrationRescueIdentity &expected,
    OtaImageCapabilityBinding &output
);
// Fresh full-image/readback proof for the parked compatibility primary while
// role-2 rescue is running.  Copying the authority tuple alone is not proof
// that the alternate slot remains bootable and unmodified.
bool platformMigrationPrimaryImageMatches(
    const MigrationRescueIdentity &expected
);

struct PlatformParkedRescueImageEvidence {
    bool valid;
    OtaPartitionIdentity primary_partition;
    OtaPartitionIdentity rescue_partition;
    OtaImageCapabilityBinding primary_capability;
    OtaImageCapabilityBinding rescue_capability;
};

// Freshly verifies the exact parked primary/rescue pair once and projects only
// the descriptor-derived capabilities needed by same-call receipt construction.
bool platformBuildParkedRescueImageEvidence(
    const MigrationRescueIdentity &primary,
    const MigrationRescueIdentity &rescue,
    PlatformParkedRescueImageEvidence &output
);
bool platformBuildConfirmedRescueIdentity(
    const OtaJournalRecord &confirmed_journal,
    MigrationRescueIdentity &output
);

// Role-3 boot-only fresh physical observation.  Every call verifies and
// hashes both canonical app partitions, checks their signed embedded
// descriptors, re-reads the eFuse secure-version floor and hashes the exact
// decoded protected state supplied by the capsule store.  No result is cached
// across calls or exposed as an authorization capability.
bool platformBuildV5OperationalBootObservation(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    OtaJournalQuality journal_quality,
    const PersistentState &decoded_state,
    uint64_t boot_session_nonce,
    OtaLocalHealth local_health,
    uint8_t *workspace,
    size_t workspace_capacity,
    OtaBootObservation &output
);

// Sole ESP-IDF owner for OTA boot-selection/validation/rollback/restart and
// target protected-state commit. Observation performs full app-image hashes,
// validates exact canonical partitions, and hashes the selected protected root.
class EspOtaCoordinatorPlatform final : public OtaCoordinatorPlatformOps {
public:
    EspOtaCoordinatorPlatform();

    bool begin(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &state_blobs,
        AtomicPersistentStore::ScratchLease &scratch_lease
    );
    // Role-2-only, read-only protected-root seam.  The opaque observation is
    // consumed exactly once.  No v4 store is marked loaded and
    // applyTargetPersistentState() is deliberately unavailable in this mode.
    bool beginV5Maintenance(
        PersistentState &state,
        V5ProtectedRootObservation &protected_root,
        AtomicPersistentStore::ScratchLease &scratch_lease
    );
    void endScratchSession();
    bool buildObservation(
        const OtaJournalRecord &journal,
        OtaJournalQuality journal_quality,
        OtaLocalHealth local_health,
        OtaBootObservation &output,
        const OtaPartitionIdentity *idle_source_partition = nullptr,
        const OtaPartitionIdentity *idle_target_partition = nullptr
    );
    bool runningImageEvidence(VerifiedOtaSourceImageEvidence &output) const;
    size_t fullImageVerificationCount() const;
    bool normalizeFactoryUndefinedRunningImage(
        const HardwareSecurityStatus &hardware,
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation,
        uint32_t &unchanged_hardware_floor
    );

    bool selectBootPartition(
        const OtaPartitionIdentity &target
    ) override;
    bool restart() override;
    bool rollbackRunningImageAndReboot() override;
    bool markRunningImageValid() override;
    bool applyTargetPersistentState(
        const OtaJournalTransaction &transaction
    ) override;

    PlatformOtaStatus status() const;

private:
    bool bindImageReadWorkspace(
        uint8_t *workspace,
        size_t capacity,
        bool *exclusive_borrowed
    );

    PersistentState *state_;
    AtomicPersistentStore *atomic_store_;
    StateBlobStore *state_blobs_;
    AtomicPersistentStore::ScratchLease *scratch_lease_;
    bool v5_protected_root_mode_;
    uint64_t v5_protected_state_generation_;
    uint8_t v5_protected_state_digest_[32];
    OtaObservedImage cached_images_[2];
    OtaImageDescriptor cached_descriptors_[2];
    OtaImageDescriptor compiled_descriptor_;
    bool cached_descriptor_present_[2];
    bool cached_disposable_prewrite_target_[2];
    bool image_evidence_attempted_[2];
    bool image_evidence_valid_[2];
    size_t full_image_verification_count_;
    OtaImageContract running_contract_;
    uint8_t running_board_id_[16];
    bool running_contract_verified_;
    uint8_t *image_read_workspace_;
    size_t image_read_workspace_capacity_;
    bool *image_read_workspace_borrowed_;
    PlatformOtaStatus status_;
    bool ready_;

    friend class ProductionOtaBootGuard;
};

// Sequential installer for an authenticated maintenance transport. It never
// selects a boot partition. Success means only that full target flash evidence
// was verified and IMAGE_VERIFIED was durably journaled.
class ProductionOtaInstaller {
public:
    ProductionOtaInstaller();
    ~ProductionOtaInstaller();

    PlatformOtaStatus begin(
        const uint8_t *encoded_manifest,
        size_t manifest_length,
        const OtaMaintenanceLeaseManager &maintenance_lease,
        const OtaBootObservation &fresh_observation,
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &state_blobs,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &journal,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        AtomicPersistentStore::ScratchLease &&scratch_lease
    );
    PlatformOtaStatus write(const uint8_t *bytes, size_t length);
    PlatformOtaStatus finish();
    void abort();

    bool active() const;
    bool journalReady() const;
    PlatformOtaStatus status() const;
    OtaStatus manifestStatus() const;

private:
    struct Impl;
    Impl *impl_;
};

// Runs deterministic reconciliation synchronously during setup, before Wi-Fi,
// BLE advertising, UWB tasks, or LAN listeners can start. Every mutation is
// followed by a fresh full observation. Public-network availability is not a
// health input. Construction performs no allocation. The first begin call
// claims and allocates the exact INTERNAL owner before it touches the supplied
// root, scratch, stores, physical evidence, or authority. Allocation failure
// is the only retryable false result and leaves every caller-owned input
// unchanged. After allocation succeeds, a false begin result is terminal: it
// clears the supplied decoded PersistentState and releases/wipes the supplied
// scratch lease. A successful normal or rescue-maintenance result leaves both
// caller-owned.
class ProductionOtaBootGuard {
public:
    ProductionOtaBootGuard();
    ~ProductionOtaBootGuard();
    ProductionOtaBootGuard(const ProductionOtaBootGuard &) = delete;
    ProductionOtaBootGuard &operator=(
        const ProductionOtaBootGuard &) = delete;
    ProductionOtaBootGuard(ProductionOtaBootGuard &&) = delete;
    ProductionOtaBootGuard &operator=(ProductionOtaBootGuard &&) = delete;

#if defined(RANGELINK_NATIVE_TESTING) && !defined(ARDUINO_ARCH_ESP32)
    // Native-only lifecycle seam.  It constructs the concrete pimpl through
    // the production INTERNAL-allocation backend, publishes one exact
    // terminal state, and exercises the same templated detach/destruct/scrub
    // core as ESP.  It is absent from every production image API.
    bool beginReleaseLifecycleForTesting(
        PlatformOtaBootTerminalKind terminal_kind,
        bool operation_active,
        bool image_read_workspace_borrowed
    );
    void clearReleaseBlockersForTesting();
    ProductionOtaBootGuardReleaseStatus
    releaseRescueValidationWriteAfterConsumeForTesting();
#endif

    bool begin(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &state_blobs,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        LegacyOtaBridgeStageBlobStore &bridge_blobs,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        AtomicPersistentStore::ScratchLease &scratch_lease,
        const HardwareSecurityStatus &hardware_security,
        bool pristine_bootstrap_only,
        OtaLocalHealth offline_local_health
    );

    // Maintenance-only counterpart for a legacy-forbidden v5 root.  It skips
    // the legacy compatibility bridge and permits no protected-state commit;
    // all journal/partition reconciliation and full image observations remain
    // active.
    bool beginV5Maintenance(
        PersistentState &state,
        V5ProtectedRootObservation &protected_root,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        AtomicPersistentStore::ScratchLease &scratch_lease,
        const HardwareSecurityStatus &hardware_security,
        OtaLocalHealth offline_local_health
    );

    bool healthy() const;
    bool maintenanceReady() const;
    bool rescueValidationWriteReady() const;
    bool faulted() const;
    PlatformOtaStatus status() const;
    const OtaJournalRecord &journal() const;
    bool terminalObservation(OtaBootObservation &output) const;

    // One-shot Role-1 normal-runtime ownership handoff.  Released and
    // AlreadyReleased are the only successful terminal results.  The call
    // refuses maintenance, phase-12, faulted, active, or borrowed-workspace
    // states.  After release every getter fails closed and no authorization
    // or journal reference may be obtained from this object.
    ProductionOtaBootGuardReleaseStatus releaseAfterNormalRuntimeHandoff();

    // Binds the pre-network INTERNAL read buffer to one fresh Role-2
    // observation platform.  The buffer is never returned as a raw pointer;
    // endScratchSession() scrubs it and releases the exclusive borrow.
    bool prepareFreshMaintenanceObservationPlatform(
        EspOtaCoordinatorPlatform &platform
    );

private:
    friend class ProductionRole1MigrationSubsystem;

    struct Impl;
    Impl *impl_;
    // Process-lifetime state machine. Aligned 32-bit atomics compile to native
    // Xtensa instructions and never require libatomic:
    // Unbegun -> BeginActive -> Live -> ReleaseActive -> Released.
    alignas(uint32_t) uint32_t lifecycle_state_;

    ProductionOtaBootGuardReleaseStatus releaseImpl(
        ProductionOtaBootGuardReleaseMode mode
    );

    // The Role-1 subsystem invokes this exactly once, after every fresh guard,
    // terminal, OTA-journal and transport-journal comparison is complete and
    // after the one-shot phase-12 capability flags have been burned.  It is
    // private so a normal/maintenance caller cannot synthesize that event.
    ProductionOtaBootGuardReleaseStatus
    releaseAfterRescueValidationWriteAuthorizationConsumed();

    bool beginInternal(
        PersistentState &state,
        AtomicPersistentStore *atomic_store,
        StateBlobStore *state_blobs,
        V5ProtectedRootObservation *v5_protected_root,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        LegacyOtaBridgeStageBlobStore *bridge_blobs,
        MigrationAuthorityBlobStore *authority_blobs,
        MigrationAuthorityCommitJournal *authority_journal,
        MigrationLifecycleBlobStore *lifecycle_blobs,
        AtomicPersistentStore::ScratchLease &scratch_lease,
        const HardwareSecurityStatus &hardware_security,
        bool pristine_bootstrap_only,
        OtaLocalHealth offline_local_health
    );
};

} // namespace production
} // namespace rangelink

#endif
