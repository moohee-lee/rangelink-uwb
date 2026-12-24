#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/persistent_state.h"
#include "protocol_contract.hpp"

namespace rangelink {
namespace production {

// LAN receipt state is deliberately independent from PersistentState v4 and
// the v5 operational capsule.  A receipt write must be durable before the
// application-state writer is entered, so embedding the WAL in either payload
// would create an unprovable cross-schema update (and would make rollback to a
// reader without the new field unsafe).
constexpr uint16_t kLanReceiptJournalSchemaVersion = 2;
constexpr size_t kLanReceiptJournalCapacity = 8;
constexpr size_t kLanReceiptJournalEncodedBytes = 1280;

enum class LanReceiptOperationKind : uint8_t {
    RegistrationDecision = 1,
    ThresholdSet = 2,
};

enum class LanReceiptStage : uint8_t {
    WitnessedNotApplied = 1,
    Applying = 2,
    Applied = 3,
};

enum class LanMinorTransitionState : uint8_t {
    ActiveBaseline = 0,
    PreparedTarget = 1,
    ActiveTarget = 2,
};

enum class LanReceiptDisposition : uint8_t {
    Applied = 1,
    NotApplied = 2,
    Conflict = 3,
};

enum class LanMaintenanceOperationKind : uint8_t {
    MigrationOpen = 1,
    MigrationCutover = 2,
};

enum class LanMaintenanceAdmissionStage : uint8_t {
    AdmittedPending = 1,
    OpenHandoffCommitted = 2,
    CutoverTerminal = 3,
    AbortedNotApplied = 4,
};

struct LanMaintenanceAdmission {
    bool occupied;
    LanMaintenanceOperationKind operation_kind;
    LanMaintenanceAdmissionStage stage;
    bool downstream_anchor_present;
    uint64_t request_sequence;
    uint64_t pre_storage_generation;
    uint64_t pre_application_receive_sequence;
    uint64_t pre_application_transmit_sequence;
    core::RequestId message_id;
    core::RequestId campaign_operation_id;
    core::RequestId attempt_operation_id;
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> pairing_credential_id;
    core::FixedBytes<16> session_nonce;
    uint32_t key_id;
    uint32_t credential_generation;
    uint64_t credential_epoch;
    uint8_t canonical_request_hash[32];
    uint8_t artifact_hash[32];
    uint8_t pre_persistent_state_hash[32];
    uint8_t downstream_anchor_hash[32];
    uint8_t downstream_commit_hash[32];
};

struct LanMaintenanceAbortEvidence {
    uint64_t storage_generation;
    uint64_t application_receive_sequence;
    uint64_t application_transmit_sequence;
    bool downstream_anchor_present;
    uint8_t persistent_state_hash[32];
    uint8_t downstream_anchor_hash[32];
};

struct LanReceiptAppliedResult {
    bool valid;
    uint8_t record_index;
    PersistentRegistrationState resulting_state;
    bool resulting_deleted;
    uint64_t status_generation;
    uint32_t credential_generation;
    uint64_t board_revision;
    uint32_t policy_revision;
    uint32_t threshold_mm;
};

struct LanReceiptJournalEntry {
    bool occupied;
    LanReceiptOperationKind operation_kind;
    LanReceiptStage stage;
    core::RequestId operation_id;
    uint8_t operation_hash[32];
    // Zero until an authenticated receipt snapshot has been prepared.  An
    // acknowledgement may remove only terminal/witness entries whose exact
    // report generation is non-zero and covered by the acknowledgement.
    uint64_t reported_generation;
    LanReceiptAppliedResult result;
};

// Sequence-zero C2/C3 upgrade control is outside both application replay
// floors.  Its stable typed descriptor, rather than an expiring wire image,
// is the durable idempotency authority across retries and restart.
struct LanUpgradeTransitionDescriptor {
    bool valid;
    core::RequestId transition_id;
    uint8_t transition_hash[32];
    uint64_t controller_epoch;
    uint64_t controller_generation;
    uint64_t board_epoch;
    uint32_t key_id;
    uint32_t credential_generation;
    uint64_t receipt_epoch;
    uint8_t baseline_minor;
    uint8_t target_minor;
};

struct LanReceiptJournalRecord {
    uint16_t schema_version;
    uint64_t generation;
    uint64_t receipt_epoch;
    uint64_t receipt_generation;
    LanMinorTransitionState minor_state;
    uint8_t selected_minor;
    bool baseline_compatibility_established;
    LanReceiptJournalEntry entries[kLanReceiptJournalCapacity];
    // Retained in PREPARED_TARGET and ACTIVE_TARGET.  Terminal retention lets
    // either C2 or C3 query the exact durable transition after response loss.
    LanUpgradeTransitionDescriptor upgrade_transition;
    // Direct maintenance first records use independent replay cursors. The
    // latest exact admission is retained until a later authenticated request
    // atomically replaces it; downstream migration/cutover A/B journals own
    // the irreversible operation result.
    uint64_t next_maintenance_receive_sequence;
    LanMaintenanceAdmission maintenance_admission;
};

struct LanReceiptIntent {
    LanReceiptOperationKind operation_kind;
    core::RequestId operation_id;
    uint8_t operation_hash[32];
};

struct LanReceiptResolution {
    LanReceiptIntent intent;
    LanReceiptDisposition disposition;
};

struct LanMinorHelloInput {
    uint8_t envelope_minor;
    bool range_advertisement;
    uint8_t baseline_minor;
    uint8_t maximum_minor;
    bool has_receipt_reconciliation;
    uint64_t receipt_epoch;
    uint64_t acknowledged_receipt_generation;
};

// Application-plane C1/C4 planning only. Sequence-zero C2/C3 controls are
// authorized by the typed transition descriptor and prepare/activate APIs.
struct LanMinorHelloPlan {
    uint8_t selected_minor;
    bool mark_baseline_compatibility_after_snapshot;
};

enum class LanReceiptStorageStatus : uint8_t {
    Ok = 0,
    NotFound,
    IoFailure,
    ResourceLimit,
};

class LanReceiptJournalBlobStore {
public:
    virtual ~LanReceiptJournalBlobStore() {}
    virtual LanReceiptStorageStatus readLanReceiptSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual LanReceiptStorageStatus writeLanReceiptSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

enum class LanReceiptJournalStatus : uint8_t {
    Ok = 0,
    Empty,
    InvalidArgument,
    NotLoaded,
    LengthMismatch,
    BadMagic,
    UnsupportedSchema,
    ChecksumMismatch,
    HashMismatch,
    InvalidField,
    IoFailure,
    ResourceLimit,
    ReadbackFailure,
    DivergentSlots,
    GenerationGap,
    GenerationExhausted,
    CapacityExhausted,
    IdempotencyConflict,
    StageViolation,
    DowngradeForbidden,
    Quarantined,
};

LanReceiptJournalStatus encodeLanReceiptJournal(
    const LanReceiptJournalRecord &record,
    uint8_t output[kLanReceiptJournalEncodedBytes]
);

LanReceiptJournalStatus decodeLanReceiptJournal(
    const uint8_t *input,
    size_t length,
    LanReceiptJournalRecord &output
);

void clearLanReceiptJournalRecord(LanReceiptJournalRecord &record);

LanReceiptJournalStatus planLanMinorHello(
    const LanReceiptJournalRecord &record,
    const LanMinorHelloInput &input,
    LanMinorHelloPlan &output
);

bool lanReceiptIntentsCoverRetainedEntries(
    const LanReceiptJournalRecord &record,
    uint64_t acknowledged_receipt_generation,
    const LanReceiptIntent *intents,
    size_t intent_count
);

class AtomicLanReceiptJournal final {
public:
    AtomicLanReceiptJournal();
    ~AtomicLanReceiptJournal();
    AtomicLanReceiptJournal(const AtomicLanReceiptJournal &) = delete;
    AtomicLanReceiptJournal &operator=(const AtomicLanReceiptJournal &) = delete;

    LanReceiptJournalStatus load(LanReceiptJournalBlobStore &store);
    LanReceiptJournalStatus initialize(
        LanReceiptJournalBlobStore &store,
        uint64_t nonzero_receipt_epoch,
        uint64_t initial_maintenance_receive_sequence = 1
    );

    bool loaded() const;
    bool quarantined() const;
    const LanReceiptJournalRecord &record() const;
    bool hasRetainedEntries() const;
    bool baselineCompatibilityEstablished() const;

    // Only after a durable physical claim, or a fresh physical window plus
    // an authenticated first Hello. No application traffic may have used the
    // new credentials. Retires the previous controller's receipts without
    // replaying/undoing operations or asserting an unknown result's outcome.
    LanReceiptJournalStatus retireForPhysicalPairing(
        LanReceiptJournalBlobStore &store,
        const PersistentPairing &fresh_pairing,
        bool physical_authorized
    );

    LanReceiptJournalStatus markBaselineCompatibilityEstablished(
        LanReceiptJournalBlobStore &store
    );

    LanReceiptJournalStatus prepareTarget(
        LanReceiptJournalBlobStore &store,
        const LanUpgradeTransitionDescriptor &transition
    );
    LanReceiptJournalStatus activateTarget(
        LanReceiptJournalBlobStore &store,
        const LanUpgradeTransitionDescriptor &transition
    );

    LanReceiptJournalStatus witness(
        LanReceiptJournalBlobStore &store,
        const LanReceiptIntent &intent
    );
    LanReceiptJournalStatus markApplying(
        LanReceiptJournalBlobStore &store,
        const LanReceiptIntent &intent
    );
    LanReceiptJournalStatus markApplied(
        LanReceiptJournalBlobStore &store,
        const LanReceiptIntent &intent,
        const LanReceiptAppliedResult &result
    );

    // Authenticates no peer by itself. The caller has already verified the
    // token and typed hash; this A/B commit/readback is the sole direct
    // maintenance replay admission before any downstream mutation.
    LanReceiptJournalStatus admitMaintenanceRequest(
        LanReceiptJournalBlobStore &store,
        const LanMaintenanceAdmission &requested
    );
    LanReceiptJournalStatus completeMaintenanceAdmission(
        LanReceiptJournalBlobStore &store,
        const LanMaintenanceAdmission &requested,
        LanMaintenanceAdmissionStage terminal_stage,
        const uint8_t downstream_commit_hash[32]
    );
    LanReceiptJournalStatus abortPendingMaintenanceAdmission(
        LanReceiptJournalBlobStore &store,
        const LanMaintenanceAdmission &requested,
        const LanMaintenanceAbortEvidence &evidence
    );

    // Advances every APPLYING entry only when the authoritative v4 operation
    // result cache proves the same kind, operation ID, typed hash, and result.
    // Missing or mismatched evidence remains APPLYING and therefore resolves
    // to conflict; it is never rewritten to notApplied.
    LanReceiptJournalStatus recoverApplying(
        LanReceiptJournalBlobStore &store,
        const PersistentState &state
    );

    // Retires only receipts already reported to and durably acknowledged by
    // this authenticated controller. Does not advance the report generation.
    LanReceiptJournalStatus acknowledgeReported(
        LanReceiptJournalBlobStore &store, uint64_t receipt_epoch,
        uint64_t acknowledged_receipt_generation);

    // Applies an acknowledgement and prepares a generation-bound resolution
    // vector in one durable journal update.  The caller must serialize exactly
    // this order and count into the next mandatory snapshot.
    LanReceiptJournalStatus prepareResolutions(
        LanReceiptJournalBlobStore &store,
        uint64_t receipt_epoch,
        uint64_t acknowledged_receipt_generation,
        const LanReceiptIntent *intents,
        size_t intent_count,
        LanReceiptResolution *resolutions,
        size_t resolution_capacity,
        uint64_t &receipt_generation
    );

private:
    void quarantineCurrentBoot();
    LanReceiptJournalRecord record_;
    bool loaded_;
    bool quarantined_;
    uint8_t active_slot_;

    // The production stack contract limits every reachable frame to 1 KiB.
    // Codec images and the candidate record therefore live with the
    // single-owner journal instead of on the loop task stack. Methods scrub
    // this workspace on every exit and never expose it to callers.
    alignas(max_align_t)
    uint8_t scratch_images_[2][kLanReceiptJournalEncodedBytes];
    LanReceiptJournalRecord scratch_record_;

    LanReceiptJournalStatus commit(
        LanReceiptJournalBlobStore &store,
        const LanReceiptJournalRecord &candidate
    );
};

} // namespace production
} // namespace rangelink
