#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_authority.h"
#include "rangelink_production/ota_reconciliation.h"

namespace rangelink {
namespace production {

class AtomicMigrationAuthorityStore;
class LegacyOtaBridgeActionIssuer;
enum class LegacyOtaBridgeAction : uint8_t;
struct LegacyOtaBridgeDecision;

constexpr uint16_t kLegacyOtaBridgeIdentitySchemaVersion = 1;
constexpr uint64_t kLegacyOtaBridgeReceiptGeneration = 1;
constexpr uint16_t kLegacyOtaBridgeStoreSchemaVersion = 1;
constexpr size_t kLegacyOtaBridgeStoreRecordBytes = 1024;

// Value captured before acknowledging a baseline, journal-less v4 OTA.  This
// is a compatibility bridge receipt, not an inferred OtaJournalTransaction.
// It binds the exact old/new app images and the exact pre/post protected roots
// so a later migration-authority bootstrap can resume after any power cut.
struct LegacyOtaBridgeIdentity {
    uint16_t schema_version;
    uint64_t receipt_generation;
    uint64_t board_epoch;
    uint8_t board_id[16];
    OtaImageContract source_image;
    OtaImageContract target_image;
    uint64_t source_state_generation;
    uint8_t source_state_digest[32];
    uint64_t target_state_generation;
    uint8_t target_state_digest[32];
    uint64_t rollback_state_generation;
    uint8_t rollback_state_digest[32];
    uint32_t source_minimum_secure_version;
    uint32_t observed_hardware_secure_floor;
    uint8_t receipt_digest[32];
};

enum class LegacyOtaBridgePrepareStatus : uint8_t {
    Ok = 0,
    NotApplicable,
    InvalidArgument,
    InvalidObservation,
    StateMismatch,
    ResourceLimit,
    HashFailure,
};

// Opaque evidence issued only after the current PersistentState, full source
// and target flash evidence, role contracts, hardware floor, and canonical
// final v4 root have all been bound.  Raw image contracts cannot mint it.
class VerifiedLegacyOtaBridgeEvidence {
public:
    VerifiedLegacyOtaBridgeEvidence();
    ~VerifiedLegacyOtaBridgeEvidence();
    VerifiedLegacyOtaBridgeEvidence(
        const VerifiedLegacyOtaBridgeEvidence &
    ) = delete;
    VerifiedLegacyOtaBridgeEvidence &operator=(
        const VerifiedLegacyOtaBridgeEvidence &
    ) = delete;
    VerifiedLegacyOtaBridgeEvidence(
        VerifiedLegacyOtaBridgeEvidence &&
    ) = delete;
    VerifiedLegacyOtaBridgeEvidence &operator=(
        VerifiedLegacyOtaBridgeEvidence &&
    ) = delete;

    bool valid() const;
    const LegacyOtaBridgeIdentity &identity() const;

private:
    void clear();

    bool valid_;
    LegacyOtaBridgeIdentity identity_;

    friend LegacyOtaBridgePrepareStatus prepareLegacyOtaBridgeEvidence(
        PersistentState &, const OtaJournalRecord &,
        const OtaBootObservation &, uint8_t *, size_t,
        VerifiedLegacyOtaBridgeEvidence &);
};

// Uses the caller's sole protected-store workspace sequentially and scrubs it
// on every exit.  `state` is restored byte-for-byte for every result.
LegacyOtaBridgePrepareStatus prepareLegacyOtaBridgeEvidence(
    PersistentState &state,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    uint8_t *workspace,
    size_t workspace_capacity,
    VerifiedLegacyOtaBridgeEvidence &evidence
);

enum class LegacyOtaBridgeDurableStageStatus : uint8_t {
    Absent = 0,
    StagedExact,
    BootstrapCompletedExact,
    RollbackStagedExact,
    RollbackCompletedExact,
    Mismatched,
    ReadFailure,
    // Historical, authority-bound handoff. Once consumed, later OTA/root
    // generations never revalidate the one-time bridge against old v4 state.
    BootstrapConsumedExact,
    // Runtime-only classification. It is never encoded as a durable stage;
    // recovery requires a fresh post-reboot observation-bound capability.
    FirstWriteTorn,
};

// This observation comes only from the typed lifecycle/bootstrap store.  A
// staged record is durable before mark-valid, so a reset after the protected
// root commit can still finish authority bootstrap without inferring history.
struct LegacyOtaBridgeDurableStageObservation {
    LegacyOtaBridgeDurableStageStatus status;
    LegacyOtaBridgeIdentity identity;
    uint64_t store_observation_serial;
    uint8_t torn_slot;
};

// Fixed two-slot storage view. Platform adapters map slot 0/1 to two fixed
// encrypted-NVS keys and never accept a caller-controlled namespace or key.
class LegacyOtaBridgeStageBlobStore {
public:
    virtual ~LegacyOtaBridgeStageBlobStore() {}
    virtual bool readLegacyBridgeSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool writeLegacyBridgeSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

class EspLegacyOtaBridgePlatform;

enum class LegacyOtaBridgeStoreStatus : uint8_t {
    Ok = 0,
    Empty,
    Degraded,
    FirstWriteTorn,
    InvalidArgument,
    InvalidEncoding,
    IoFailure,
    ReadbackFailure,
    HashFailure,
    ResourceLimit,
    GenerationExhausted,
    IllegalTransition,
    IdentityMismatch,
    RepairRequired,
    NotLoaded,
    Quarantined,
};

// Power-cut-safe bridge provenance. The first successful mutation is repaired
// to both slots before mark-valid/rollback, and every later transition writes
// the inactive slot followed by full readback. It stores exact provenance,
// never an inferred OTA transaction.
class AtomicLegacyOtaBridgeStageStore {
public:
    AtomicLegacyOtaBridgeStageStore();
    AtomicLegacyOtaBridgeStageStore(
        const AtomicLegacyOtaBridgeStageStore &) = delete;
    AtomicLegacyOtaBridgeStageStore &operator=(
        const AtomicLegacyOtaBridgeStageStore &) = delete;
    AtomicLegacyOtaBridgeStageStore(
        AtomicLegacyOtaBridgeStageStore &&) = delete;
    AtomicLegacyOtaBridgeStageStore &operator=(
        AtomicLegacyOtaBridgeStageStore &&) = delete;

    LegacyOtaBridgeStoreStatus load(
        LegacyOtaBridgeStageBlobStore &store,
        uint8_t *workspace,
        size_t workspace_capacity,
        LegacyOtaBridgeDurableStageObservation &observation
    );
    LegacyOtaBridgeStoreStatus repairRedundancy(
        LegacyOtaBridgeStageBlobStore &store,
        uint8_t *workspace,
        size_t workspace_capacity
    );
#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    // Native storage-fault testing only. Production recovery is deliberately
    // unavailable until migration authority consumes the fresh post-reboot
    // action proof and supplies its dedicated one-shot recovery admission.
    LegacyOtaBridgeStoreStatus recoverFirstWrite(
        LegacyOtaBridgeStageBlobStore &store,
        LegacyOtaBridgeDurableStageStatus first_status,
        const VerifiedLegacyOtaBridgeEvidence &evidence,
        uint8_t *workspace,
        size_t workspace_capacity
    );
#endif
    LegacyOtaBridgeStoreStatus stageCompatibility(
        LegacyOtaBridgeStageBlobStore &store,
        const VerifiedLegacyOtaBridgeEvidence &evidence,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    LegacyOtaBridgeStoreStatus stageRollback(
        LegacyOtaBridgeStageBlobStore &store,
        const VerifiedLegacyOtaBridgeEvidence &evidence,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    LegacyOtaBridgeStoreStatus completeCompatibility(
        LegacyOtaBridgeStageBlobStore &store,
        const LegacyOtaBridgeIdentity &identity,
        const MigrationLifecycleRootIdentity &authority_root,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    LegacyOtaBridgeStoreStatus consumeCompatibility(
        LegacyOtaBridgeStageBlobStore &store,
        const LegacyOtaBridgeIdentity &identity,
        const MigrationLifecycleRootIdentity &authority_root,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    LegacyOtaBridgeStoreStatus completeRollback(
        LegacyOtaBridgeStageBlobStore &store,
        const LegacyOtaBridgeIdentity &identity,
        const MigrationLifecycleRootIdentity &authority_root,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    LegacyOtaBridgeStoreStatus consumeRollback(
        LegacyOtaBridgeStageBlobStore &store,
        const LegacyOtaBridgeIdentity &identity,
        const MigrationLifecycleRootIdentity &authority_root,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    bool loaded() const;
    bool degraded() const;
    bool quarantined() const;
    uint64_t generation() const;
    const LegacyOtaBridgeDurableStageObservation &observation() const;
    const MigrationLifecycleRootIdentity *completedAuthorityRoot() const;

private:
    // Production access is intentionally limited to the platform object that
    // also consumes migration authority's fresh, action-scoped pristine
    // admission.  A torn first write must never be recoverable from reusable
    // bridge evidence through a caller-visible API.
    LegacyOtaBridgeStoreStatus recoverFirstWriteAuthorized(
        LegacyOtaBridgeStageBlobStore &store,
        LegacyOtaBridgeDurableStageStatus first_status,
        const VerifiedLegacyOtaBridgeEvidence &evidence,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    LegacyOtaBridgeStoreStatus commit(
        LegacyOtaBridgeStageBlobStore &store,
        LegacyOtaBridgeDurableStageStatus next_status,
        const LegacyOtaBridgeIdentity &identity,
        const MigrationLifecycleRootIdentity *authority_root,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    bool loaded_;
    bool degraded_;
    bool quarantined_;
    uint8_t active_slot_;
    uint8_t repair_slot_;
    uint64_t generation_;
    LegacyOtaBridgeDurableStageObservation observation_;
    MigrationLifecycleRootIdentity authority_root_;
    bool authority_root_present_;
    bool first_write_torn_;
    uint8_t torn_slot_;
    uint64_t observation_serial_;
    alignas(max_align_t) uint8_t private_working_storage_[4096];
    bool private_working_in_use_;

    friend class EspLegacyOtaBridgePlatform;
};

enum class LegacyOtaBridgeAction : uint8_t {
    NotApplicable = 0,
    StageCompatibilityBootstrap,
    StageRollback,
    MarkRunningImageValid,
    CommitConfirmedProtectedState,
    FinalizeCompatibilityBootstrap,
    ClearRolledBackPendingState,
    FinalizeRolledBackBootstrap,
    ContinueNormalBoot,
    RollbackRunningImage,
    Quarantine,
};

enum class LegacyOtaBridgeActionPurpose : uint8_t {
    NormalMutation = 0,
    RecoverFirstCompatibilityWrite,
    RecoverFirstRollbackWrite,
};

// Fresh, one-shot proof of the exact bridge action selected from a complete
// signed/full-flash observation. This is intentionally distinct from the
// reusable value evidence above: only migration authority may take it to mint
// an action-scoped pristine-bootstrap mutation permit. The issuer binds it to
// one boot nonce, monotonically increasing observation sequence, full bridge
// identity, and nonzero serial. Every take attempt clears it.
class VerifiedLegacyOtaBridgeAction {
public:
    VerifiedLegacyOtaBridgeAction();
    ~VerifiedLegacyOtaBridgeAction();
    VerifiedLegacyOtaBridgeAction(
        const VerifiedLegacyOtaBridgeAction &
    ) = delete;
    VerifiedLegacyOtaBridgeAction &operator=(
        const VerifiedLegacyOtaBridgeAction &
    ) = delete;
    VerifiedLegacyOtaBridgeAction(
        VerifiedLegacyOtaBridgeAction &&
    ) = delete;
    VerifiedLegacyOtaBridgeAction &operator=(
        VerifiedLegacyOtaBridgeAction &&
    ) = delete;

    bool valid() const;

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    // Native-only inspection preserves production opacity while allowing the
    // platform wiring test to prove action/nonce/sequence tamper rejection.
    LegacyOtaBridgeAction actionForTesting() const;
    LegacyOtaBridgeActionPurpose purposeForTesting() const;
    uint64_t bootSessionNonceForTesting() const;
    uint64_t observationSequenceForTesting() const;
    static bool takeForTesting(
        VerifiedLegacyOtaBridgeAction &proof,
        LegacyOtaBridgeAction expected_action,
        LegacyOtaBridgeActionPurpose expected_purpose,
        LegacyOtaBridgeIdentity &identity,
        LegacyOtaBridgeDurableStageStatus &first_status,
        uint8_t &torn_slot,
        uint64_t &store_observation_serial,
        uint64_t &boot_session_nonce,
        uint64_t &observation_sequence,
        uint64_t &issuer_serial
    );
#endif

private:
    void clear();
    bool takeForPristineAuthority(
        LegacyOtaBridgeAction expected_action,
        LegacyOtaBridgeActionPurpose expected_purpose,
        LegacyOtaBridgeIdentity &identity,
        LegacyOtaBridgeDurableStageStatus &first_status,
        uint8_t &torn_slot,
        uint64_t &store_observation_serial,
        uint64_t &boot_session_nonce,
        uint64_t &observation_sequence,
        uint64_t &issuer_serial
    );

    bool valid_;
    LegacyOtaBridgeAction action_;
    LegacyOtaBridgeActionPurpose purpose_;
    LegacyOtaBridgeIdentity identity_;
    LegacyOtaBridgeDurableStageStatus first_status_;
    uint8_t torn_slot_;
    uint64_t store_observation_serial_;
    uint64_t boot_session_nonce_;
    uint64_t observation_sequence_;
    uint64_t issuer_serial_;
    LegacyOtaBridgeActionIssuer *issuer_;

    friend class LegacyOtaBridgeActionIssuer;
    friend class AtomicMigrationAuthorityStore;
};

// Volatile per-boot issuer for the pristine compatibility bridge. It is not a
// durable authority and cannot mutate anything by itself. Migration authority
// consumes the issued proof and combines it with exact Empty authority/journal
// plus a pristine lifecycle attestation before issuing a mutation permit.
class LegacyOtaBridgeActionIssuer {
public:
    LegacyOtaBridgeActionIssuer();
    ~LegacyOtaBridgeActionIssuer();

    bool beginBootSession(uint64_t nonzero_boot_session_nonce);
    bool issue(
        uint64_t observation_sequence,
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation,
        const VerifiedLegacyOtaBridgeEvidence *prepared_evidence,
        const LegacyOtaBridgeDurableStageObservation &durable_stage,
        VerifiedLegacyOtaBridgeAction &output,
        LegacyOtaBridgeDecision &decision
    );
#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    // Compact native-only factory for consumers that test authority binding
    // without duplicating the full flash-observation fixture. It preserves
    // the real issuer's newest-serial/stale-consume semantics.
    bool sealForTesting(
        LegacyOtaBridgeAction action,
        LegacyOtaBridgeActionPurpose purpose,
        const LegacyOtaBridgeIdentity &identity,
        LegacyOtaBridgeDurableStageStatus first_status,
        uint8_t torn_slot,
        uint64_t store_observation_serial,
        uint64_t boot_session_nonce,
        uint64_t observation_sequence,
        VerifiedLegacyOtaBridgeAction &output
    );
#endif
    bool quarantined() const;

private:
    bool consume(
        VerifiedLegacyOtaBridgeAction &proof,
        LegacyOtaBridgeAction expected_action,
        LegacyOtaBridgeActionPurpose expected_purpose,
        LegacyOtaBridgeIdentity &identity,
        LegacyOtaBridgeDurableStageStatus &first_status,
        uint8_t &torn_slot,
        uint64_t &store_observation_serial,
        uint64_t &boot_session_nonce,
        uint64_t &observation_sequence,
        uint64_t &issuer_serial
    );
    void cancel(uint64_t issuer_serial);

    uint64_t boot_session_nonce_;
    uint64_t last_observation_sequence_;
    uint64_t next_issuer_serial_;
    uint64_t outstanding_issuer_serial_;
    bool started_;
    bool quarantined_;

    friend class VerifiedLegacyOtaBridgeAction;
};

enum class LegacyOtaBridgeReason : uint8_t {
    Consistent = 0,
    NotLegacyPending,
    ObservationIncomplete,
    IdentityMismatch,
    ImageMismatch,
    CapabilityMismatch,
    ProtectedStateMismatch,
    HardwareSecureFloorMismatch,
    LocalHealthFailed,
    DurableStageMismatch,
};

struct LegacyOtaBridgeDecision {
    LegacyOtaBridgeAction action;
    LegacyOtaBridgeReason reason;
};

LegacyOtaBridgeDecision reconcileLegacyOtaBridge(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    const VerifiedLegacyOtaBridgeEvidence *prepared_evidence,
    const LegacyOtaBridgeDurableStageObservation &durable_stage
);

enum class LegacyOtaBridgeCoordinatorStatus : uint8_t {
    Ok = 0,
    AwaitingFreshObservation,
    InvalidBootSession,
    EvidenceFailure,
    PlatformFailure,
    Quarantined,
};

struct LegacyOtaBridgeCoordinatorResult {
    LegacyOtaBridgeCoordinatorStatus status;
    LegacyOtaBridgeDecision decision;
    bool mutation_attempted;
    bool mutation_succeeded;
};

class LegacyOtaBridgePlatformOps {
public:
    virtual ~LegacyOtaBridgePlatformOps() {}
    virtual bool stageCompatibilityBootstrap(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) = 0;
    virtual bool markLegacyRunningImageValid(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) = 0;
    virtual bool commitLegacyConfirmedProtectedState(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) = 0;
    virtual bool finalizeCompatibilityBootstrap(
        const LegacyOtaBridgeIdentity &identity
    ) = 0;
    virtual bool stageLegacyRollback(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) = 0;
    virtual bool rollbackLegacyRunningImageAndReboot(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) = 0;
    virtual bool clearRolledBackLegacyPendingState(
        const LegacyOtaBridgeIdentity &identity
    ) = 0;
    virtual bool finalizeRolledBackBootstrap(
        const LegacyOtaBridgeIdentity &identity
    ) = 0;
};

// Enforces one mutation per fresh platform observation.  It deliberately
// retains no receipt/evidence across reboot; recovery authority comes only
// from the durable typed stage observation.
class LegacyOtaBridgeCoordinator {
public:
    LegacyOtaBridgeCoordinator();
    bool beginBootSession(uint64_t nonzero_boot_session_nonce);
    LegacyOtaBridgeCoordinatorResult step(
        uint64_t observation_sequence,
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation,
        const VerifiedLegacyOtaBridgeEvidence *prepared_evidence,
        const LegacyOtaBridgeDurableStageObservation &durable_stage,
        LegacyOtaBridgePlatformOps &platform
    );
    bool quarantined() const;

private:
    uint64_t boot_session_nonce_;
    uint64_t last_observation_sequence_;
    bool started_;
    bool quarantined_;
};

} // namespace production
} // namespace rangelink
