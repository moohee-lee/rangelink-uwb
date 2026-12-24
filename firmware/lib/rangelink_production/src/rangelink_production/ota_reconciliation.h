#pragma once

#include <stdint.h>

#include "rangelink_production/ota_transaction_contract.h"

namespace rangelink {
namespace production {

// Values map one-for-one to the meaningful ESP-IDF OTA states, but this pure
// core deliberately has no ESP headers or numeric ESP enum dependency.
enum class OtaPlatformImageState : uint8_t {
    Unknown = 0,
    New = 1,
    PendingVerify = 2,
    Valid = 3,
    Invalid = 4,
    Aborted = 5,
    Undefined = 6,
};

enum class OtaLocalHealth : uint8_t {
    Pending = 0,
    Passed = 1,
    Failed = 2,
};

enum class OtaObservationStatus : uint8_t {
    Complete = 0,
    Incomplete,
    PlatformFailure,
    ResourceFailure,
};

enum class OtaImageEvidenceStatus : uint8_t {
    Verified = 0,
    Unavailable,
    ReadFailure,
    HashFailure,
    InvalidMetadata,
};

enum class OtaProtectedStateStatus : uint8_t {
    Loaded = 0,
    Missing,
    IoFailure,
    ResourceFailure,
    Invalid,
    Quarantined,
};

// Fresh read-only hardware evidence from esp_efuse_read_secure_version().
// This is independent of PersistentState.minimum_secure_version, which is a
// logical protected-state value and must never be treated as an eFuse proof.
enum class OtaHardwareSecureFloorStatus : uint8_t {
    Unknown = 0,
    Complete,
    ReadFailure,
};

enum class OtaJournalQuality : uint8_t {
    Clean = 0,
    RecoveredCorruptPeer,
};

enum class OtaSelectionLeaseStatus : uint8_t {
    Absent = 0,
    ArmedForCurrentBoot,
};

enum class OtaSelectionLeasePurpose : uint8_t {
    None = 0,
    SelectTarget,
    ReturnToSource,
};

// Volatile coordinator evidence.  It is intentionally not journaled: a reset
// revokes the lease, bounding retries after a target crashes before catch-up.
struct OtaSelectionLease {
    OtaSelectionLeaseStatus status;
    OtaSelectionLeasePurpose purpose;
    uint64_t boot_session_nonce;
    uint64_t journal_generation;
    uint8_t transaction_digest[32];
    OtaPartitionIdentity destination_partition;
};

struct OtaObservedImage {
    OtaImageEvidenceStatus evidence_status;
    OtaPartitionIdentity partition;
    uint32_t image_size;
    uint8_t image_digest[32];
    uint64_t software_version;
    uint32_t secure_version;
    OtaPlatformImageState state;
    OtaImageCapabilityBinding capability;
};

struct OtaObservedProtectedState {
    OtaProtectedStateStatus status;
    bool board_identity_provisioned;
    uint8_t board_id[16];
    uint64_t active_generation;
    uint8_t active_digest[32];
    uint64_t installed_software_version;
    uint32_t minimum_secure_version;
    bool ota_pending_confirmation;
    OtaImageSlot ota_pending_partition;
    uint64_t ota_pending_software_version;
    uint32_t ota_pending_secure_version;
    uint8_t ota_pending_image_digest[32];
};

struct OtaBootObservation {
    OtaObservationStatus status;
    OtaJournalQuality journal_quality;
    // Fresh, non-zero identity of the current boot.  The volatile selection
    // lease must carry this exact value; journal generation alone does not
    // prove that a lease survived only within one boot.
    uint64_t current_boot_session_nonce;
    OtaPartitionIdentity canonical_ota0;
    OtaPartitionIdentity canonical_ota1;
    OtaPartitionIdentity running_partition;
    OtaPartitionIdentity boot_partition;
    OtaPlatformImageState running_state;
    OtaObservedImage running_image;
    OtaObservedImage source;
    OtaObservedImage target;
    OtaObservedProtectedState protected_state;
    OtaHardwareSecureFloorStatus hardware_secure_floor_status;
    uint32_t hardware_secure_floor;
    OtaSelectionLease selection_lease;
    OtaLocalHealth local_health;
};

// Postcondition evidence of the platform-owned one-time legacy compatibility
// bridge. This proof alone does not establish the pre-clear legacy pending
// digest/source/root transition; the platform bridge authority must bind and
// durably retain that separate provenance before consuming it.
// It is intentionally not an inferred schema-1 OTA transaction: journal is
// exact logical NONE, pending state is empty, and a fresh role-1 full-image,
// protected-root, and hardware-floor observation is carried to authority.
struct OtaCompatibilityBridgeProof {
    uint16_t journal_schema_version;
    uint64_t journal_generation;
    uint64_t boot_session_nonce;
    uint8_t board_id[16];
    OtaPartitionIdentity running_partition;
    OtaPartitionIdentity boot_partition;
    OtaTerminalImageIdentity compatibility_image;
    uint32_t hardware_secure_floor;
    uint64_t persistent_state_generation;
    uint8_t persistent_state_digest[32];
    uint64_t persistent_installed_software_version;
    uint32_t persistent_minimum_secure_version;
};

enum class OtaReconcileAction : uint8_t {
    ContinueNormalBoot = 0,
    ArmSelectionLease,
    SelectTargetBoot,
    // Coordinator contract: on this iteration, durably advance
    // IMAGE_VERIFIED->BOOT_SELECTED, verify readback, arm a nonce-bound
    // volatile lease, and return.  The very next fresh observation in the
    // same boot may yield SelectTargetBoot; no set-boot occurs in this step.
    PersistBootSelected,
    RebootIntoTarget,
    PersistRunningPending,
    AwaitLocalHealth,
    PersistHealthPassed,
    RollbackRunningImage,
    MarkRunningValid,
    ApplyTargetPersistentState,
    PersistConfirmed,
    PersistRescueReturnPrepared,
    ArmSourceReturnLease,
    SelectSourceBoot,
    RebootIntoSource,
    PersistRescueParked,
    PersistRescueMaintenance,
    PersistRescueRecoveryMaintenance,
    PersistRescueReturnRecoveryMaintenance,
    ContinueRescueMaintenance,
    ResetAfterObservedRollback,
    RepairJournalRedundancy,
    Quarantine,
    // Role-1 may only reconstruct the exact signed plan and either complete a
    // fresh full readback or invalidate/rewrite the inactive target at offset
    // zero. This action never starts normal services or selects a boot image.
    ContinueRescueValidationWrite,
};

enum class OtaReconcileReason : uint8_t {
    Consistent = 0,
    ObservationIncomplete,
    IdentityMismatch,
    ImageMismatch,
    CapabilityMismatch,
    TransactionKindMismatch,
    ProtectedStateMismatch,
    HardwareSecureFloorMismatch,
    PlatformStateMismatch,
    LocalHealthFailed,
    UntrackedPendingImage,
    RollbackObserved,
};

// Role-2's authority-bound v5 root is readable for reconciliation but this
// compatibility binary has neither a v5 writer permit nor authority to
// recreate/mutate the retired v4 root. Keep the policy native-testable rather
// than relying on call-site convention.
enum class V5MaintenanceProtectedRootAccess : uint8_t {
    Observe = 0,
    ApplyTargetPersistentState,
    LegacyCompatibilityBridgeMutation,
};

bool v5MaintenanceProtectedRootAccessAllowed(
    V5MaintenanceProtectedRootAccess access
);

struct OtaReconcileDecision {
    OtaReconcileAction action;
    OtaReconcileReason reason;
};

OtaReconcileDecision reconcileOtaBoot(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
);

// Converts only a decision backed by fresh source/target observations into
// the value-bearing authority required by resetAfterObservedRollback().
bool makeOtaRollbackProof(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaRollbackProof &proof
);
bool makeOtaRescueReturnRecoveryProof(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaRescueReturnRecoveryProof &proof
);
bool makeOtaConfirmedResetProof(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaConfirmedResetProof &proof
);
bool makeOtaTerminalReceipt(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaTerminalReceipt &receipt
);
bool validateOtaTerminalReceipt(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    const OtaTerminalReceipt &receipt
);
bool makeOtaCompatibilityBridgeProof(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaCompatibilityBridgeProof &proof
);

} // namespace production
} // namespace rangelink
