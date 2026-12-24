#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "protocol_contract.hpp"

namespace rangelink {
namespace production {

// This journal is deliberately independent from the legacy v4 protected
// state.  Once role-1 migration freezes v4, every migration-only replay and
// transmit mutation is owned here until a typed floor merge is consumed.
constexpr uint16_t kRole1MigrationTransportJournalLegacySchemaVersion = 1;
constexpr uint16_t kRole1MigrationTransportJournalSchemaVersion = 2;
constexpr size_t kRole1MigrationTransportJournalEncodedBytes = 768;
// One process-lifetime owner supplies this arena to every atomic journal that
// is allowed to touch a given physical A/B store.  The journal never allocates
// from the heap and never exposes the mutable bytes to callers.
constexpr size_t kRole1MigrationTransportJournalWorkingSetBytes = 8192;
constexpr size_t kRole1MigrationTransportMaximumAttempts = 8;
// Initial migration owns Ready+Terminal for attempt zero and four exact
// responses for every possible reconnect attempt.  The complete range is
// reserved once in v4 and can never be extended by this journal.
constexpr uint64_t kRole1MigrationTransportReservedTransmitSequences =
    2U + (kRole1MigrationTransportMaximumAttempts - 1U) * 4U;
static_assert(kRole1MigrationTransportReservedTransmitSequences == 30U,
              "Role-1 migration reservation contract changed");

// The legacy application-session path consumes the application replay floor.
// A direct maintenance first record owns a distinct receipt-journal cursor and
// must never be exported back into the application floor during cutover.
enum class Role1MaintenanceIngressPlane : uint8_t {
    LegacyApplicationSession = 0,
    DirectMaintenanceSession = 1,
};

enum class Role1MigrationTransportStage : uint8_t {
    Prepared = 1,
    Accepted = 2,
    Frozen = 3,
    CompatibilityTerminal = 4,
    Completed = 5,
    Quarantined = 6,
    // The final replay floors were merged through the typed one-shot v4
    // bridge and the matching capsule/authority catch-up was read back.
    Consumed = 7,
    // Durable before any v4 mutation.  It binds both the exact old v4 root
    // and the exact expected post-reservation frozen root.
    PreFreezeIntent = 8,
};

enum class Role1MigrationTransportAttemptState : uint8_t {
    Active = 1,
    Abandoned = 2,
    Completed = 3,
};

enum class Role1MigrationExactWriteKind : uint8_t {
    None = 0,
    HelloResult = 1,
    MandatorySnapshot = 2,
    Ready = 3,
    Terminal = 4,
};

enum class Role1MigrationTransportProgress : uint8_t {
    AwaitingHelloResult = 1,
    AwaitingMandatorySnapshot = 2,
    ReadyPermitted = 3,
    ReadyDelivered = 4,
    TerminalDelivered = 5,
};

enum class Role1MigrationExactWriteState : uint8_t {
    None = 0,
    Pending = 1,
    Completed = 2,
    Abandoned = 3,
};

enum class Role1MigrationTransportMutation : uint8_t {
    Prepare = 1,
    Stage = 2,
    Inbound = 3,
    FreshAttempt = 4,
    BeginExactWrite = 5,
    FinishExactWrite = 6,
    RecoverBoot = 7,
    ConsumeFloors = 8,
    Quarantine = 9,
    AbandonAttempt = 10,
    PreFreezeIntent = 11,
};

enum class Role1MigrationTransportStatus : uint8_t {
    Ok = 0,
    Empty,
    InvalidArgument,
    NotLoaded,
    BadMagic,
    UnsupportedSchema,
    LengthMismatch,
    CrcMismatch,
    DigestMismatch,
    InvalidField,
    IoFailure,
    ReadbackFailure,
    DivergentSlots,
    GenerationGap,
    ImpossibleHistory,
    GenerationExhausted,
    SequenceExhausted,
    AttemptLimit,
    WrongCampaign,
    WrongAttempt,
    InvalidTransition,
    PendingWrite,
    NoPendingWrite,
    ResourceLimit,
    HashFailure,
    Quarantined,
};

enum class Role1MigrationTransportBootMode : uint8_t {
    NormalRuntime = 0,
    StickyPreparation,
    StickyMaintenance,
    StickyFloorMerge,
    StickyPostMerge,
    Quarantined,
};

enum class Role1MigrationReplayFloorCatchUpPhase : uint8_t {
    RescueVerified = 1,
};

struct Role1MigrationTransportBootDecision {
    Role1MigrationTransportBootMode mode;
    bool abandon_active_attempt_before_reconnect;
    bool abandon_pending_exact_write_before_reconnect;
    bool fresh_attempt_must_start_at_offset_zero;
};

struct Role1MigrationTransportCampaignBinding {
    core::FixedBytes<16> board_id;
    uint64_t board_epoch;
    core::FixedBytes<16> pairing_credential_id;
    uint32_t credential_key_id;
    uint64_t credential_generation;
    uint64_t credential_epoch;
    uint64_t frozen_v4_generation;
    uint8_t frozen_v4_digest[32];
    uint8_t signed_manifest_digest[32];
    core::RequestId root_campaign_operation_id;
};

struct Role1MigrationTransportPreparation {
    Role1MigrationTransportCampaignBinding campaign;
    Role1MaintenanceIngressPlane ingress_plane;
    core::RequestId initial_attempt_operation_id;
    uint64_t initial_session_serial;
    // The frozen application floor remains unchanged in v4. The direct
    // maintenance open sequence is independently consumed by the transport
    // journal; legacy same-session admission requires the two to match.
    uint64_t frozen_v4_receive_floor;
    uint64_t migration_open_sequence;
    // The range was reserved and committed in v4 before its digest above was
    // captured.  End is exclusive and is never extended by this journal.
    uint64_t reserved_transmit_begin;
    uint64_t reserved_transmit_end;
};

// Phase one of initial migration admission.  No v4 writer may be entered
// until this exact intent has survived A/B write and full readback.  The
// expected_frozen_campaign carries the deterministic post-reservation v4
// generation and digest; expected_old_v4_* identifies its sole predecessor.
struct Role1MigrationTransportPreFreezeIntent {
    Role1MigrationTransportCampaignBinding expected_frozen_campaign;
    Role1MaintenanceIngressPlane ingress_plane;
    uint64_t expected_old_v4_generation;
    uint8_t expected_old_v4_digest[32];
    core::RequestId initial_attempt_operation_id;
    uint64_t initial_session_serial;
    uint64_t frozen_v4_receive_floor;
    uint64_t migration_open_sequence;
    uint64_t reserved_transmit_begin;
    uint64_t reserved_transmit_end;
};

struct Role1MigrationTransportAttemptAdmission {
    core::RequestId operation_id;
    uint64_t session_serial;
    uint64_t attempt_serial;
    uint32_t required_image_offset;
};

struct Role1MigrationTransportRecord {
    uint64_t journal_generation;
    Role1MigrationTransportStage stage;
    Role1MigrationTransportAttemptState attempt_state;
    Role1MigrationExactWriteKind exact_write_kind;
    Role1MigrationExactWriteState exact_write_state;
    Role1MigrationTransportMutation last_mutation;
    uint8_t attempt_history_count;
    Role1MigrationTransportProgress transport_progress;
    Role1MaintenanceIngressPlane ingress_plane;

    Role1MigrationTransportCampaignBinding campaign;
    core::RequestId attempt_operation_id;
    uint64_t session_serial;
    uint64_t attempt_serial;

    uint64_t rx_replay_floor;
    uint64_t rx_cursor;
    uint64_t rx_high_watermark;
    uint64_t tx_reservation_begin;
    uint64_t tx_next_sequence;
    uint64_t tx_reserved_end;
    uint64_t tx_reserved_high_watermark;

    uint64_t exact_write_attempt_serial;
    uint64_t exact_write_session_serial;
    core::RequestId exact_write_operation_id;
    uint64_t exact_write_sequence;
    uint8_t exact_write_payload_digest[32];
    uint64_t attempt_abandonment_count;
    core::RequestId
        attempt_operation_history[kRole1MigrationTransportMaximumAttempts];

    uint64_t merged_v4_generation;
    uint8_t merged_v4_digest[32];
    uint64_t catchup_capsule_generation;
    uint8_t catchup_capsule_digest[32];
    uint64_t catchup_authority_generation;
    uint8_t catchup_authority_digest[32];
    uint8_t floor_merge_receipt_digest[32];
    uint64_t merged_rx_next_sequence;
    uint64_t merged_tx_next_sequence;
    Role1MigrationReplayFloorCatchUpPhase catchup_phase;
    uint64_t parked_terminal_generation;
    uint8_t parked_terminal_digest[32];

    // Immutable 2PC predecessor anchor.  Encoded in the 40-byte reserved
    // region immediately before the record digest.
    uint64_t pre_freeze_old_v4_generation;
    uint8_t pre_freeze_old_v4_digest[32];
};

class Role1MigrationTransportJournalBlobStore {
public:
    virtual ~Role1MigrationTransportJournalBlobStore() {}
    virtual bool readRole1MigrationTransportSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

struct Role1MigrationExactWritePermit {
    bool valid;
    Role1MigrationExactWriteKind kind;
    uint64_t write_attempt_serial;
    core::RequestId operation_id;
    uint64_t session_serial;
    uint64_t sequence;
    uint8_t payload_digest[32];
};

enum class Role1MigrationExactWriteOutcome : uint8_t {
    ExactFullWrite = 1,
    AbandonedWithoutExactFullWrite = 2,
};

// Data-only export.  It authorizes nothing by itself; the platform's trusted
// one-shot verifier below must merge and read back the exact floors.
struct Role1MigrationReplayFloorExport {
    uint64_t source_journal_generation;
    Role1MigrationTransportCampaignBinding campaign;
    uint64_t rx_next_sequence;
    uint64_t tx_next_sequence;
    uint8_t export_digest[32];
};

struct Role1MigrationReplayFloorMergeObservation {
    uint64_t source_journal_generation;
    Role1MigrationTransportCampaignBinding campaign;
    uint64_t merged_v4_generation;
    uint8_t merged_v4_digest[32];
    uint64_t merged_rx_next_sequence;
    uint64_t merged_tx_next_sequence;
    uint64_t catchup_capsule_generation;
    uint8_t catchup_capsule_digest[32];
    uint64_t catchup_authority_generation;
    uint8_t catchup_authority_digest[32];
    uint8_t export_digest[32];
    uint8_t merge_receipt_digest[32];
    Role1MigrationReplayFloorCatchUpPhase catchup_phase;
    uint64_t parked_terminal_generation;
    uint8_t parked_terminal_digest[32];
};

class Role1MigrationReplayFloorMergeVerifier {
public:
    virtual ~Role1MigrationReplayFloorMergeVerifier() {}
    // Must be one-shot and recovery-idempotent for export_digest: after the
    // external merge committed but before this journal reached Consumed, a
    // retry returns the same freshly read-back observation without reapplying
    // an unrelated mutation.
    virtual bool recoverOrConsumeReplayFloorMerge(
        const Role1MigrationReplayFloorExport &requested,
        Role1MigrationReplayFloorMergeObservation &observation
    ) = 0;
};

Role1MigrationTransportStatus encodeRole1MigrationTransportRecord(
    const Role1MigrationTransportRecord &record,
    uint8_t output[kRole1MigrationTransportJournalEncodedBytes]
);

Role1MigrationTransportStatus decodeRole1MigrationTransportRecord(
    const uint8_t *input,
    size_t length,
    Role1MigrationTransportRecord &record
);

class Role1MigrationTransportJournalWorkingSet final {
public:
    Role1MigrationTransportJournalWorkingSet();
    ~Role1MigrationTransportJournalWorkingSet();
    Role1MigrationTransportJournalWorkingSet(
        const Role1MigrationTransportJournalWorkingSet &) = delete;
    Role1MigrationTransportJournalWorkingSet &operator=(
        const Role1MigrationTransportJournalWorkingSet &) = delete;

    bool idle() const;
    bool scrubbedForTesting() const;
#if defined(RANGELINK_NATIVE_TESTING)
    bool tryReserveForTesting(size_t required, size_t alignment);
    void releaseForTesting();
#endif

private:
    void *tryAcquire(size_t required, size_t alignment);
    void release();
    bool overlaps(const void *address, size_t length) const;

    alignas(max_align_t)
        uint8_t storage_[kRole1MigrationTransportJournalWorkingSetBytes];
    bool leased_;

    friend class AtomicRole1MigrationTransportJournal;
    friend class Role1MigrationTransportJournalStrictObserver;
    friend class Role1MigrationTransportJournalWorkingLease;
};

// Strict read-only physical A/B observation for a live transport owner.  It
// shares the caller-owned exclusive working set but owns no journal/session
// state, binds no store and grants no mutation authority.  In particular,
// observing an authenticated FreshAttempt cannot recreate the reboot-only
// transport rebind fence.  A recoverably torn peer is legal only for the
// stateful boot loader; this live observer rejects that ambiguity even when
// the selected record is valid.  Empty is authoritative with a zero record;
// every failure leaves both outputs zero.
class Role1MigrationTransportJournalStrictObserver final {
public:
    explicit Role1MigrationTransportJournalStrictObserver(
        Role1MigrationTransportJournalWorkingSet &working_set);
    ~Role1MigrationTransportJournalStrictObserver();
    Role1MigrationTransportJournalStrictObserver(
        const Role1MigrationTransportJournalStrictObserver &) = delete;
    Role1MigrationTransportJournalStrictObserver &operator=(
        const Role1MigrationTransportJournalStrictObserver &) = delete;

    Role1MigrationTransportStatus observe(
        Role1MigrationTransportJournalBlobStore &store,
        Role1MigrationTransportRecord &record,
        Role1MigrationTransportBootDecision &decision
    );

private:
    Role1MigrationTransportJournalWorkingSet &working_set_;
};

class AtomicRole1MigrationTransportJournal final {
public:
    explicit AtomicRole1MigrationTransportJournal(
        Role1MigrationTransportJournalWorkingSet &working_set);
    ~AtomicRole1MigrationTransportJournal();
    AtomicRole1MigrationTransportJournal(
        const AtomicRole1MigrationTransportJournal &) = delete;
    AtomicRole1MigrationTransportJournal &operator=(
        const AtomicRole1MigrationTransportJournal &) = delete;

    Role1MigrationTransportStatus load(
        Role1MigrationTransportJournalBlobStore &store,
        Role1MigrationTransportRecord &record,
        Role1MigrationTransportBootDecision &decision
    );

    Role1MigrationTransportStatus preparePreFreezeIntent(
        Role1MigrationTransportJournalBlobStore &store,
        const Role1MigrationTransportPreFreezeIntent &intent,
        Role1MigrationTransportRecord &record
    );

    // Phase two is legal only when the live v4 store was independently proven
    // to equal intent.expected_frozen_campaign.  The final preparation must be
    // an exact restatement of the durable intent; it cannot choose new floors,
    // identities, operation IDs, or a different frozen root.
    Role1MigrationTransportStatus finalizePreparedCampaign(
        Role1MigrationTransportJournalBlobStore &store,
        const Role1MigrationTransportPreFreezeIntent &intent,
        const Role1MigrationTransportPreparation &preparation,
        Role1MigrationTransportRecord &record,
        Role1MigrationTransportAttemptAdmission &admission
    );

    Role1MigrationTransportStatus currentPreFreezeIntent(
        Role1MigrationTransportPreFreezeIntent &intent
    ) const;

    Role1MigrationTransportStatus advanceStage(
        Role1MigrationTransportJournalBlobStore &store,
        Role1MigrationTransportStage expected,
        Role1MigrationTransportStage next,
        Role1MigrationTransportRecord &record
    );

    Role1MigrationTransportStatus recordInboundSequence(
        Role1MigrationTransportJournalBlobStore &store,
        const core::RequestId &attempt_operation_id,
        uint64_t session_serial,
        uint64_t sequence,
        Role1MigrationTransportRecord &record
    );

    Role1MigrationTransportStatus abandonAttempt(
        Role1MigrationTransportJournalBlobStore &store,
        const core::RequestId &attempt_operation_id,
        uint64_t session_serial,
        Role1MigrationTransportRecord &record
    );

    // A rebooted/reconnected campaign may only use the same immutable binding
    // and a never-before-used operation ID.  The authenticated fresh Hello may
    // consume a forward reservation gap, but the image offset is always zero.
    Role1MigrationTransportStatus beginFreshAttempt(
        Role1MigrationTransportJournalBlobStore &store,
        const Role1MigrationTransportCampaignBinding &campaign,
        const core::RequestId &fresh_attempt_operation_id,
        uint64_t fresh_session_serial,
        uint64_t authenticated_hello_sequence,
        Role1MigrationTransportRecord &record,
        Role1MigrationTransportAttemptAdmission &admission
    );

    Role1MigrationTransportStatus beginExactWrite(
        Role1MigrationTransportJournalBlobStore &store,
        Role1MigrationExactWriteKind kind,
        const core::RequestId &attempt_operation_id,
        uint64_t session_serial,
        const uint8_t payload_digest[32],
        Role1MigrationTransportRecord &record,
        Role1MigrationExactWritePermit &permit
    );

    Role1MigrationTransportStatus finishExactWrite(
        Role1MigrationTransportJournalBlobStore &store,
        const Role1MigrationExactWritePermit &permit,
        Role1MigrationExactWriteOutcome outcome,
        Role1MigrationTransportRecord &record
    );

    // Called after load before any reconnect.  A pending exact write is never
    // retried because the peer may have observed a prefix; its sequence and
    // attempt are durably abandoned in one mutation.
    Role1MigrationTransportStatus recoverAfterBoot(
        Role1MigrationTransportJournalBlobStore &store,
        Role1MigrationTransportRecord &record,
        Role1MigrationTransportBootDecision &decision
    );

    Role1MigrationTransportStatus exportFinalReplayFloors(
        Role1MigrationReplayFloorExport &output
    ) const;

    Role1MigrationTransportStatus consumeFinalReplayFloorMerge(
        Role1MigrationTransportJournalBlobStore &store,
        Role1MigrationReplayFloorMergeVerifier &verifier,
        Role1MigrationTransportRecord &record
    );

    bool loaded() const;
    bool quarantined() const;
    bool hasRecord() const;
    bool currentImageSha256(uint8_t output[32]) const;
    Role1MigrationTransportBootDecision bootDecision() const;

private:
    Role1MigrationTransportStatus commitCandidate(
        Role1MigrationTransportJournalBlobStore &store,
        Role1MigrationTransportRecord &candidate,
        Role1MigrationTransportRecord &output
    );
    Role1MigrationTransportStatus currentInputMatchStatus(
        const Role1MigrationTransportRecord &provided
    );
    void enterQuarantine();

    Role1MigrationTransportJournalWorkingSet &working_set_;
    bool loaded_;
    bool quarantined_;
    bool has_record_;
    bool recoverable_peer_;
    // Volatile boot/session fence.  Loading any pre-existing transport
    // record cannot resurrect the authenticated socket/session that owned it.
    // Transport mutations remain blocked until beginFreshAttempt() durably
    // binds a new Hello operation and session serial.
    bool transport_rebind_required_;
    uint8_t active_slot_;
    uint8_t recoverable_peer_slot_;
    size_t recoverable_peer_length_;
    Role1MigrationTransportJournalBlobStore *bound_store_;
    Role1MigrationTransportRecord current_;
    bool merge_attempt_active_;
    Role1MigrationReplayFloorExport merge_requested_;
    Role1MigrationReplayFloorMergeObservation merge_observation_;
    Role1MigrationTransportRecord merge_candidate_;
    uint8_t active_image_[kRole1MigrationTransportJournalEncodedBytes];
    uint8_t recoverable_peer_image_[
        kRole1MigrationTransportJournalEncodedBytes];
};

} // namespace production
} // namespace rangelink
