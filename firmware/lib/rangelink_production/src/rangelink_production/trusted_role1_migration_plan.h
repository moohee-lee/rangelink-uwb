#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/platform_role1_rescue_installer.h"
#include "rangelink_production/role1_migration_transport_journal.h"

namespace rangelink {
namespace production {

class ProductionRole1MigrationSubsystem;
class ProductionOtaBootGuard;
class ProductionRole1MigrationPlanOwner;
class TrustedRole1MigrationPlanCoordinator;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
class Role1RescueValidationBootRetryAuthorizationTestAccess;
#endif

constexpr uint16_t kRole1CompatibilityCheckpointSchemaVersion = 1;
constexpr size_t kRole1CompatibilityReceiptCanonicalBytes = 416;
constexpr size_t kRole1CompatibilityCheckpointBytes = 704;
constexpr size_t kRole1MigrationTransportSnapshotComparisonBytes =
    2U * kRole1MigrationTransportJournalEncodedBytes;
constexpr size_t kRole1OtaJournalSnapshotComparisonBytes =
    2U * kOtaJournalEncodedBytes;

enum class Role1CompatibilityCheckpointState : uint8_t {
    Present = 1,
    Consumed = 2,
};

enum class Role1CompatibilityCheckpointStorageStatus : uint8_t {
    Ok = 0,
    NotFound,
    IoFailure,
    ResourceLimit,
};

enum class Role1CompatibilityCheckpointStatus : uint8_t {
    Ok = 0,
    Empty,
    InvalidArgument,
    InvalidEncoding,
    IoFailure,
    ResourceLimit,
    HashFailure,
    ReadbackFailure,
    RepairRequired,
    DivergentSlots,
    GenerationGap,
    GenerationExhausted,
    NotLoaded,
    Quarantined,
};

class Role1CompatibilityCheckpointBlobStore {
public:
    virtual ~Role1CompatibilityCheckpointBlobStore() {}
    virtual Role1CompatibilityCheckpointStorageStatus readCheckpointSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual Role1CompatibilityCheckpointStorageStatus writeCheckpointSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

#if defined(ARDUINO_ARCH_ESP32)
class EspProtectedNvsStore;

// Concrete protected-NVS adapter.  It reuses the already secure-initialized
// `rangelink/state5` namespace and accepts only the exact checkpoint wire
// length; it never initializes, erases, or downgrades the encrypted partition.
class EspRole1CompatibilityCheckpointBlobStore final
    : public Role1CompatibilityCheckpointBlobStore {
public:
    explicit EspRole1CompatibilityCheckpointBlobStore(
        EspProtectedNvsStore &protected_store
    );
    ~EspRole1CompatibilityCheckpointBlobStore() override;
    EspRole1CompatibilityCheckpointBlobStore(
        const EspRole1CompatibilityCheckpointBlobStore &) = delete;
    EspRole1CompatibilityCheckpointBlobStore &operator=(
        const EspRole1CompatibilityCheckpointBlobStore &) = delete;

    bool begin();
    bool ready() const;
    Role1CompatibilityCheckpointStorageStatus readCheckpointSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    Role1CompatibilityCheckpointStorageStatus writeCheckpointSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

private:
    EspProtectedNvsStore &protected_store_;
    uint32_t handle_;
};
#endif

// Protected, mirrored checkpoint retained only across the one non-atomic
// boundary where the compatibility terminal journal has been consumed but the
// RescueValidation/ImageVerified successor is not yet durable.
struct Role1CompatibilityCheckpointRecord {
    uint64_t generation;
    Role1CompatibilityCheckpointState state;
    uint64_t expected_none_generation;
    uint64_t authority_record_generation;
    MigrationPhase authority_phase;
    uint8_t authority_image_sha256[32];
    uint64_t board_epoch;
    uint8_t board_id[16];
    MigrationOtaJournalIdentity primary_ota;
    uint64_t source_storage_generation;
    uint8_t source_image_sha256[32];
    uint8_t receipt_sha256[32];
    OtaTerminalReceipt receipt;
};

struct Role1CompatibilityCheckpointMetadata {
    uint64_t generation;
    Role1CompatibilityCheckpointState state;
    uint8_t image_sha256[32];
    bool redundancy_degraded;
};

// Pure, read-only boot classification for the phase-12 Role-1 rescue writer.
// StickyRetry does not mint a write permit and does not authorize a listener;
// the platform OTA guard must still return its typed, fresh physical
// ContinueRescueValidationWrite terminal in this boot.  RepairRequired is
// accepted only as a selected, structurally exact read-only predecessor; the
// authenticated continuation repairs and freshly reloads it before issuing a
// retry permit.
enum class Role1RescueValidationBootBindingStatus : uint8_t {
    NotApplicable = 0,
    StickyRetry,
    RecoveryRequired,
    ResourceLimit,
    Quarantined,
};

// Compares the complete canonical wire images, not a selected tuple of WAL
// fields.  Callers supply a bounded scratch buffer so the phase-12 preflight
// and authorization path remains allocation-free and does not place two
// 768-byte images on the boot task stack.  The workspace is scrubbed on every
// return, including encode failure.
bool role1MigrationTransportSnapshotsExact(
    const Role1MigrationTransportRecord &left,
    const Role1MigrationTransportRecord &right,
    uint8_t *workspace,
    size_t workspace_capacity
);

// Builds the one and only canonical FreshAttempt successor of predecessor in
// caller-owned storage, then compares its full wire image with observed.  No
// selected-field shortcut is permitted: campaign, predecessor anchors,
// sequence reservations, replay floors, parked/catch-up state and all prior
// attempt history remain byte-for-byte bound.  expected_scratch is scrubbed on
// failure and contains the exact observed successor on success.
bool role1MigrationFreshAttemptTransitionExact(
    const Role1MigrationTransportRecord &predecessor,
    const Role1MigrationTransportRecord &observed,
    const core::RequestId &attempt_operation_id,
    uint64_t session_serial,
    uint64_t authenticated_hello_sequence,
    Role1MigrationTransportRecord &expected_scratch,
    uint8_t *workspace,
    size_t workspace_capacity
);

// Schema-2 OTA journal counterpart.  This binds every encoded transaction
// field (including forward-compatibility flags, image capabilities, version
// floors, target-root digest and predecessor receipt) and avoids struct
// padding comparisons.
bool role1OtaJournalSnapshotsExact(
    const OtaJournalRecord &left,
    const OtaJournalRecord &right,
    uint8_t *workspace,
    size_t workspace_capacity
);

Role1RescueValidationBootBindingStatus
classifyRole1RescueValidationBootBinding(
    Role1MigrationTransportStatus transport_status,
    const Role1MigrationTransportRecord &transport,
    OtaJournalStatus ota_status,
    const OtaJournalRecord &ota,
    Role1CompatibilityCheckpointStatus checkpoint_status,
    const Role1CompatibilityCheckpointRecord &checkpoint,
    const Role1CompatibilityCheckpointMetadata &checkpoint_metadata,
    MigrationAuthorityStatus authority_status,
    const MigrationAuthorityRecord &authority,
    const MigrationAuthorityMetadata &authority_metadata,
    const V5LegacySourceIdentity &live_source
);

// Volatile, one-shot bridge from the platform OTA guard's fresh physical
// ContinueRescueValidationWrite terminal to the trusted plan coordinator.
// It is never serialized and has no public seal/take operation.  A phase-12
// journal plus a fresh signed plan is insufficient to mint a retry permit
// without this exact same-boot capability.
class Role1RescueValidationBootRetryIssuer {
public:
    virtual ~Role1RescueValidationBootRetryIssuer() {}

private:
    virtual bool consumeRescueValidationBootRetryAuthorization(
        const void *guard_identity,
        uint64_t authorization_serial,
        uint64_t boot_session_nonce,
        uint64_t journal_observation_serial,
        uint64_t journal_generation,
        const uint8_t transaction_digest[32]
    ) = 0;

    friend class Role1RescueValidationBootRetryAuthorization;
};

class Role1RescueValidationBootRetryAuthorization final {
public:
    Role1RescueValidationBootRetryAuthorization();
    ~Role1RescueValidationBootRetryAuthorization();
    Role1RescueValidationBootRetryAuthorization(
        const Role1RescueValidationBootRetryAuthorization &) = delete;
    Role1RescueValidationBootRetryAuthorization &operator=(
        const Role1RescueValidationBootRetryAuthorization &) = delete;
    Role1RescueValidationBootRetryAuthorization(
        Role1RescueValidationBootRetryAuthorization &&) = delete;
    Role1RescueValidationBootRetryAuthorization &operator=(
        Role1RescueValidationBootRetryAuthorization &&) = delete;
    bool valid() const;

private:
    void clear();
    bool seal(
        Role1RescueValidationBootRetryIssuer &issuer,
        const ProductionOtaBootGuard &guard,
        ProductionRole1MigrationPlanOwner &owner,
        TrustedRole1MigrationPlanCoordinator &consumer,
        AtomicOtaJournalStore &journal_issuer,
        OtaJournalBlobStore &journal_store,
        uint64_t authorization_serial,
        uint64_t journal_observation_serial,
        const Role1MigrationTransportRecord &transport,
        const OtaJournalRecord &ota,
        const OtaBootObservation &observation
    );
    bool consume(
        TrustedRole1MigrationPlanCoordinator &consumer,
        AtomicOtaJournalStore &journal_issuer,
        OtaJournalBlobStore &journal_store,
        uint64_t current_journal_observation_serial,
        const OtaJournalRecord &ota,
        const uint8_t expected_transaction_digest[32],
        const uint8_t canonical_signed_manifest_digest[32],
        uint8_t *workspace,
        size_t workspace_capacity
    );

    bool valid_;
    Role1RescueValidationBootRetryIssuer *issuer_;
    const void *guard_identity_;
    ProductionRole1MigrationPlanOwner *owner_;
    TrustedRole1MigrationPlanCoordinator *consumer_;
    AtomicOtaJournalStore *journal_issuer_;
    OtaJournalBlobStore *journal_store_;
    uint64_t authorization_serial_;
    uint64_t journal_observation_serial_;
    uint64_t boot_session_nonce_;
    uint64_t journal_generation_;
    OtaJournalRecord ota_snapshot_;
    uint8_t transaction_digest_[32];
    uint8_t board_id_[16];
    uint64_t persistent_state_generation_;
    uint8_t persistent_state_digest_[32];
    OtaPartitionIdentity source_partition_;
    OtaPartitionIdentity target_partition_;
    uint8_t signed_manifest_digest_[32];

    friend class ProductionRole1MigrationSubsystem;
    friend class ProductionRole1MigrationPlanOwner;
    friend class TrustedRole1MigrationPlanCoordinator;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    friend class Role1RescueValidationBootRetryAuthorizationTestAccess;
#endif
};

Role1CompatibilityCheckpointStatus encodeRole1CompatibilityCheckpoint(
    const Role1CompatibilityCheckpointRecord &record,
    uint8_t output[kRole1CompatibilityCheckpointBytes]
);
Role1CompatibilityCheckpointStatus decodeRole1CompatibilityCheckpoint(
    const uint8_t *input,
    size_t length,
    Role1CompatibilityCheckpointRecord &record
);

class AtomicRole1CompatibilityCheckpointStore final {
public:
    AtomicRole1CompatibilityCheckpointStore();
    ~AtomicRole1CompatibilityCheckpointStore();
    AtomicRole1CompatibilityCheckpointStore(
        const AtomicRole1CompatibilityCheckpointStore &) = delete;
    AtomicRole1CompatibilityCheckpointStore &operator=(
        const AtomicRole1CompatibilityCheckpointStore &) = delete;

    Role1CompatibilityCheckpointStatus load(
        Role1CompatibilityCheckpointBlobStore &store,
        Role1CompatibilityCheckpointRecord &record,
        Role1CompatibilityCheckpointMetadata &metadata
    );
    Role1CompatibilityCheckpointStatus repairRedundancy(
        Role1CompatibilityCheckpointBlobStore &store
    );
    bool loaded() const;
    bool quarantined() const;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    Role1CompatibilityCheckpointStatus persistCompatibilityReceiptForTesting(
        Role1CompatibilityCheckpointBlobStore &store,
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &authority_metadata,
        const OtaTerminalReceipt &receipt,
        Role1CompatibilityCheckpointRecord &record,
        Role1CompatibilityCheckpointMetadata &metadata
    );
    Role1CompatibilityCheckpointStatus consumeAfterImageVerifiedForTesting(
        Role1CompatibilityCheckpointBlobStore &store,
        const OtaJournalRecord &journal,
        const uint8_t expected_transaction_digest[32],
        Role1CompatibilityCheckpointRecord &record,
        Role1CompatibilityCheckpointMetadata &metadata
    );
#endif

private:
    Role1CompatibilityCheckpointStatus persistCompatibilityReceipt(
        Role1CompatibilityCheckpointBlobStore &store,
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &authority_metadata,
        const OtaTerminalReceipt &receipt,
        Role1CompatibilityCheckpointRecord &record,
        Role1CompatibilityCheckpointMetadata &metadata
    );
    Role1CompatibilityCheckpointStatus consumeAfterImageVerified(
        Role1CompatibilityCheckpointBlobStore &store,
        const OtaJournalRecord &journal,
        const uint8_t expected_transaction_digest[32],
        Role1CompatibilityCheckpointRecord &record,
        Role1CompatibilityCheckpointMetadata &metadata
    );
    Role1CompatibilityCheckpointStatus writeMirrored(
        Role1CompatibilityCheckpointBlobStore &store,
        const Role1CompatibilityCheckpointRecord &record,
        Role1CompatibilityCheckpointMetadata &metadata
    );
    void clear();
    bool loaded_;
    bool quarantined_;
    bool degraded_;
    bool mutating_;
    uint8_t repair_slot_;
    Role1CompatibilityCheckpointBlobStore *bound_store_;
    Role1CompatibilityCheckpointRecord selected_;
    // Second decoded slot during load().  Holding both records as members keeps
    // load() off a multi-kilobyte stack frame; it is zeroized as soon as the
    // selection is decided and is never read outside load().
    Role1CompatibilityCheckpointRecord peer_;
    uint8_t selected_image_[kRole1CompatibilityCheckpointBytes];
    uint8_t selected_image_sha256_[32];

    friend class TrustedRole1MigrationPlanCoordinator;
};

enum class TrustedRole1MigrationPlanStatus : uint8_t {
    Ok = 0,
    AlreadyComplete,
    PeerReplicationRequired,
    InvalidArgument,
    InvalidState,
    NeedsFreshTerminalProof,
    NeedsInstalledRescueEvidence,
    CheckpointFailure,
    AuthorityFailure,
    JournalFailure,
    IntentFailure,
    LifecycleFailure,
    CapsuleFailure,
    EvidenceFailure,
    ResourceLimit,
    RecoveryRequired,
    Quarantined,
};

// Production owner for the only Role-1 migration ordering.  It contains no
// network transport and exposes no raw mutation permit.  Every method is safe
// to call again after a reboot once the participating A/B stores have loaded.
class TrustedRole1MigrationPlanCoordinator final {
public:
    TrustedRole1MigrationPlanCoordinator();
    ~TrustedRole1MigrationPlanCoordinator();
    TrustedRole1MigrationPlanCoordinator(
        const TrustedRole1MigrationPlanCoordinator &) = delete;
    TrustedRole1MigrationPlanCoordinator &operator=(
        const TrustedRole1MigrationPlanCoordinator &) = delete;

    // Order owned in one call frame:
    // checkpoint mirror -> authority receipt bind -> terminal consume ->
    // exact authority reload -> exact-NONE permit -> ImageVerified publish ->
    // ImageVerified readback -> checkpoint tombstone.
    TrustedRole1MigrationPlanStatus beginOrResumeRescueValidation(
        AtomicRole1CompatibilityCheckpointStore &checkpoint,
        Role1CompatibilityCheckpointBlobStore &checkpoint_blobs,
        ProductionRole1RescueInstaller &installer,
        VerifiedRole1RescueInstall *installed_rescue,
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        OtaJournalRecord &ota_record,
        const OtaTerminalReceipt *initial_compatibility_receipt,
        VerifiedOtaTerminalReceipt *fresh_compatibility_proof,
        V5LoadedCapsuleEvidence *fresh_capsule,
        uint8_t *workspace,
        size_t workspace_capacity,
        Role1RescueValidationBootRetryAuthorization *boot_retry = nullptr
    );

    // Durably accepts one RescueParked/RescueValidation terminal and consumes
    // that exact physical OTA journal to logical NONE in the same call frame.
    // A reboot after the authority commit is recovered by reissuing the
    // acceptance from a fresh proof; a reboot after the journal commit is
    // complete only when NONE is the exact parked generation + 1 successor.
    // Nullable evidence is accepted solely for that already-complete NONE
    // recovery state. Recovery-maintenance terminals intentionally use a
    // separate maintenance path and are never erased by this API.
    TrustedRole1MigrationPlanStatus acceptRescueValidationTerminal(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        OtaJournalRecord &ota_record,
        const OtaTerminalReceipt *fresh_terminal_receipt,
        VerifiedOtaTerminalReceipt *fresh_terminal_proof,
        V5LoadedCapsuleEvidence *fresh_capsule,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    // Stages and fully re-reads the signed operational plan, then consumes the
    // one-shot StagePermit together with fresh CurrentRescueImage evidence in
    // the authority's private exact first-arm path.
    TrustedRole1MigrationPlanStatus stageAndArmCutover(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicMigrationOperationalIntentStore &intent,
        MigrationOperationalIntentBlobStore &intent_blobs,
        const OtaManifestV2 &signed_operational_manifest,
        const OtaV2VerificationContext &verification_context,
        const OtaTransactionContractInput &transaction_input,
        MigrationRuntimeEvidence &fresh_rescue_runtime,
        V5LoadedCapsuleEvidence &fresh_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    // A successful first arm intentionally leaves its RescueVerified
    // predecessor in the other physical root.  This separate reboot-resumable
    // step consumes a second fresh capsule/runtime observation and publishes
    // the generation+1 otherwise-identical CutoverArmed successor.
    TrustedRole1MigrationPlanStatus replicateCutoverArmedPeer(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicMigrationOperationalIntentStore &intent,
        MigrationOperationalIntentBlobStore &intent_blobs,
        MigrationRuntimeEvidence &fresh_rescue_runtime,
        V5LoadedCapsuleEvidence &fresh_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    // The irreversible latch is reachable only after the loaded authority
    // proves both A/B peers are at least CutoverArmed.  A power cut that leaves
    // one forbidden lifecycle peer is repaired only from the typed loaded
    // Forbidden record before normal boot may continue.
    TrustedRole1MigrationPlanStatus forbidLegacyAfterBothAuthorityPeersArmed(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        const MigrationAuthorityRecord &authority_record,
        AtomicMigrationLifecycleLatch &lifecycle,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        MigrationRuntimeEvidence *fresh_rescue_runtime,
        uint8_t *workspace,
        size_t workspace_capacity
    );

private:
    bool active_;
    // Call-scoped working set.  `ScopedCoordinatorCall` already admits one call
    // at a time through `active_`, so these are single-owner for the duration of
    // that call.  They were locals until the production stack budget measured
    // stageAndArmCutover() at a 2,480-byte reachable frame; every exit path
    // still zeroizes them.
    MigrationAuthorityRecord staged_next_;
    MigrationOperationalTargetIdentity staged_target_;
    MigrationOperationalIntentEvidence staged_evidence_;
    // Same call-scoped ownership for the rescue-validation checkpoint pair.
    // They were locals until the production stack budget measured
    // beginOrResumeRescueValidation() at a 1,472-byte reachable frame.
    Role1CompatibilityCheckpointRecord staged_checkpoint_;
    Role1CompatibilityCheckpointMetadata staged_checkpoint_metadata_;
    // Same ownership for the one-shot intent stage permit; stageAndArmCutover()
    // still measured a 1,296-byte reachable frame with it as a local.
    MigrationOperationalIntentStagePermit staged_permit_;
    void reconstructStagedEvidence();
    void reconstructStagedPermit();
};

// Concrete production entry owner.  A future authenticated Role-1 artifact
// transport is given this sink, not flash/journal/authority primitives.  The
// owner retains the one-shot full-readback evidence and hands it directly to
// the trusted coordinator in the same object lifetime.
class ProductionRole1MigrationPlanOwner final {
public:
    explicit ProductionRole1MigrationPlanOwner(
        Role1RescueInstallerPlatformOps &platform
    );
    ~ProductionRole1MigrationPlanOwner();
    ProductionRole1MigrationPlanOwner(
        const ProductionRole1MigrationPlanOwner &) = delete;
    ProductionRole1MigrationPlanOwner &operator=(
        const ProductionRole1MigrationPlanOwner &) = delete;

    PlatformRole1RescueInstallerStatus prepareSignedRescueArtifact(
        const Role1RescueInstallPlan &plan
    );
    PlatformRole1RescueInstallerStatus beginSignedRescueArtifact();
    PlatformRole1RescueInstallerStatus writeSignedRescueArtifact(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    );
    PlatformRole1RescueInstallerStatus finishSignedRescueArtifact();
    PlatformRole1RescueInstallerStatus recoverSignedRescueArtifact();
    void abortArtifactDelivery();
    bool hasVerifiedInstalledRescue() const;
    bool rescueArtifactTargetWriteIntentReady() const;
    bool rescueArtifactRequiresOffsetZeroRewrite() const;
    bool rescueArtifactRecoveryRestartRequired() const;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    bool bindRescueTargetWriteIntentForTesting(bool reboot_retry = false);
#endif

    TrustedRole1MigrationPlanStatus beginOrResumeRescueValidation(
        AtomicRole1CompatibilityCheckpointStore &checkpoint,
        Role1CompatibilityCheckpointBlobStore &checkpoint_blobs,
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        OtaJournalRecord &ota_record,
        const OtaTerminalReceipt *initial_compatibility_receipt,
        VerifiedOtaTerminalReceipt *fresh_compatibility_proof,
        V5LoadedCapsuleEvidence *fresh_capsule,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    TrustedRole1MigrationPlanStatus acceptRescueValidationTerminal(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        OtaJournalRecord &ota_record,
        const OtaTerminalReceipt *fresh_terminal_receipt,
        VerifiedOtaTerminalReceipt *fresh_terminal_proof,
        V5LoadedCapsuleEvidence *fresh_capsule,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    TrustedRole1MigrationPlanStatus stageAndArmCutover(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicMigrationOperationalIntentStore &intent,
        MigrationOperationalIntentBlobStore &intent_blobs,
        const OtaManifestV2 &signed_operational_manifest,
        const OtaV2VerificationContext &verification_context,
        const OtaTransactionContractInput &transaction_input,
        MigrationRuntimeEvidence &fresh_rescue_runtime,
        V5LoadedCapsuleEvidence &fresh_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    TrustedRole1MigrationPlanStatus replicateCutoverArmedPeer(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicMigrationOperationalIntentStore &intent,
        MigrationOperationalIntentBlobStore &intent_blobs,
        MigrationRuntimeEvidence &fresh_rescue_runtime,
        V5LoadedCapsuleEvidence &fresh_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    TrustedRole1MigrationPlanStatus forbidLegacyAfterBothAuthorityPeersArmed(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        const MigrationAuthorityRecord &authority_record,
        AtomicMigrationLifecycleLatch &lifecycle,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        MigrationRuntimeEvidence *fresh_rescue_runtime,
        uint8_t *workspace,
        size_t workspace_capacity
    );

private:
    bool attachRescueValidationBootRetryAuthorization(
        Role1RescueValidationBootRetryAuthorization &authorization
    );

    ProductionRole1RescueInstaller installer_;
    VerifiedRole1RescueInstall installed_rescue_;
    TrustedRole1MigrationPlanCoordinator coordinator_;
    Role1RescueValidationBootRetryAuthorization *boot_retry_authorization_;

    friend class ProductionRole1MigrationSubsystem;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    friend class Role1RescueValidationBootRetryAuthorizationTestAccess;
#endif
};

} // namespace production
} // namespace rangelink
