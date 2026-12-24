#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/ota_transaction_contract.h"

namespace rangelink {
namespace production {

class EspOtaCoordinatorPlatform;

// Exact worst path is seven fresh observations: one degraded-journal repair,
// then the target-boot health/validation/root/confirmation chain.  Keep one
// defensive slot while bounding boot work and flash/state observations.
constexpr size_t kOtaBootMaximumFreshObservations = 16;

enum class OtaCoordinatorStatus : uint8_t {
    Ok = 0,
    AwaitingFreshObservation,
    InvalidBootSession,
    InvalidLeaseEvidence,
    JournalFailure,
    PlatformFailure,
    ProofFailure,
    LegacyPendingRejected,
    Quarantined,
};

enum class OtaMutationKind : uint8_t {
    None = 0,
    ArmSelectionLease,
    SelectTargetBoot,
    PersistBootSelected,
    Restart,
    PersistRunningPending,
    PersistHealthPassed,
    RollbackAndReboot,
    MarkRunningValid,
    ApplyTargetPersistentState,
    PersistConfirmed,
    PersistRescueReturnPrepared,
    ArmSourceReturnLease,
    SelectSourceBoot,
    PersistRescueParked,
    PersistRescueMaintenance,
    PersistRescueRecoveryMaintenance,
    PersistRescueReturnRecoveryMaintenance,
    ResetAfterObservedRollback,
    ResetAfterConfirmed,
    RepairJournalRedundancy,
};

enum class OtaMaintenanceLeaseMode : uint8_t {
    None = 0,
    NormalRuntime,
    RescueRuntime,
};

struct OtaCoordinatorResult {
    OtaCoordinatorStatus status;
    OtaReconcileDecision decision;
    OtaMutationKind mutation;
    bool mutation_succeeded;
};

// This is the sole platform authority for boot selection, image validation,
// rollback/reboot, restart, and the target protected-root commit. Production
// code must not call the corresponding ESP-IDF APIs outside this adapter.
class OtaCoordinatorPlatformOps {
public:
    virtual ~OtaCoordinatorPlatformOps() {}
    virtual bool selectBootPartition(
        const OtaPartitionIdentity &target
    ) = 0;
    virtual bool restart() = 0;
    virtual bool rollbackRunningImageAndReboot() = 0;
    virtual bool markRunningImageValid() = 0;
    virtual bool applyTargetPersistentState(
        const OtaJournalTransaction &transaction
    ) = 0;
};

class OtaBootCoordinator {
public:
    OtaBootCoordinator();

    // One-shot per physical boot and per coordinator instance. A repeated call,
    // including nonce rotation after quarantine, is rejected without changing
    // lease, observation sequence, or fail-closed state.
    bool beginBootSession(uint64_t nonzero_boot_session_nonce);
    void populateVolatileEvidence(OtaBootObservation &observation) const;

    // observation_sequence must increase for every fresh platform observation.
    // Exactly one mutation (including a journal or volatile-lease write) is
    // attempted per accepted sequence.
    OtaCoordinatorResult step(
        uint64_t observation_sequence,
        const OtaBootObservation &observation,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &journal,
        OtaCoordinatorPlatformOps &platform
    );

    const OtaSelectionLease &selectionLease() const;
    bool quarantined() const;

private:
    uint64_t boot_session_nonce_;
    uint64_t last_observation_sequence_;
    OtaSelectionLease selection_lease_;
    bool started_;
    bool quarantined_;
};

struct OtaMaintenanceLease {
    bool active;
    OtaMaintenanceLeaseMode mode;
    uint64_t boot_session_nonce;
    uint64_t journal_generation;
    OtaJournalPhase journal_phase;
    OtaTransactionKind transaction_kind;
    uint8_t transaction_digest[32];
    uint8_t board_id[16];
    OtaPartitionIdentity source_partition;
    uint32_t source_image_size;
    uint64_t source_software_version;
    uint32_t source_secure_version;
    uint32_t hardware_secure_floor;
    uint8_t source_image_digest[32];
    uint64_t persistent_state_generation;
    uint8_t persistent_state_digest[32];
    uint64_t persistent_installed_software_version;
    uint32_t persistent_minimum_secure_version;
};

// Opaque proof that the exact running app image was fully read from flash and
// that its Secure-Boot-covered embedded capability descriptor was decoded. A
// caller cannot promote a raw OtaImageContract into this type.
class VerifiedOtaSourceImageEvidence {
public:
    VerifiedOtaSourceImageEvidence();
    bool valid() const;

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    static VerifiedOtaSourceImageEvidence sealForTesting(
        const uint8_t board_id[16],
        const OtaImageContract &contract
    );
#endif

private:
    bool valid_;
    uint8_t board_id_[16];
    OtaImageContract contract_;

    friend class EspOtaCoordinatorPlatform;
    friend class OtaMaintenanceLeaseManager;
};

// Freezes the exact running image and persistent root for an installation.
// Runtime state writers must be quiesced before acquire and remain quiesced
// until release; validate() detects any root/image drift before journal begin.
class OtaMaintenanceLeaseManager {
public:
    OtaMaintenanceLeaseManager();
    bool acquire(
        const uint8_t board_id[16],
        const VerifiedOtaSourceImageEvidence &source_evidence,
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation
    );
    bool acquireRescueMaintenance(
        const uint8_t board_id[16],
        const VerifiedOtaSourceImageEvidence &source_evidence,
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation,
        const OtaTerminalReceipt &receipt,
        OtaDurableAuthorityAcceptance &acceptance
    );
    bool validate(
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation
    ) const;
    void release();
    const OtaMaintenanceLease &lease() const;
    const OtaImageContract &sourceContract() const;

private:
    OtaMaintenanceLease lease_;
    OtaImageContract source_contract_;
};

} // namespace production
} // namespace rangelink
