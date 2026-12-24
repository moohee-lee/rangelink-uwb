#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/controller_challenge.h"

namespace rangelink {
namespace production {

enum class ControllerRotationPhase : uint8_t {
    Stable = 0,
    Prepared,
    NewProven,
    Committed,
    Finalized,
    PhysicalCommitted,
};

struct ControllerCredentialAuthority {
    uint8_t credential_id[16];
    uint32_t key_id;
    uint64_t generation;
    uint8_t proof_key[32];
};

struct ControllerRotationRecord {
    uint64_t record_generation;
    uint8_t board_id[16];
    uint64_t controller_epoch;
    ControllerRotationPhase phase;
    ControllerCredentialAuthority active;
    ControllerCredentialAuthority prepared;
    ControllerCredentialAuthority retiring;
    uint8_t rotation_id[16];
    uint8_t rotation_hash[32];
    uint8_t terminal_rotation_id[16];
    uint8_t terminal_rotation_hash[32];
};

struct ControllerRotationRequest {
    uint8_t rotation_id[16];
    uint8_t rotation_hash[32];
    ControllerCredentialAuthority candidate;
};

enum class ControllerRotationStatus : uint8_t {
    Advanced = 0,
    Idempotent,
    InvalidArgument,
    InvalidState,
    InvalidRecord,
    AuthenticationFailure,
    GenerationExhausted,
    TransactionConflict,
};

constexpr uint16_t kControllerRotationSchemaVersion = 1;
constexpr size_t kControllerRotationRecordBytes = 321;
constexpr size_t kControllerRotationEncodedWorkspaceBytes =
    kControllerRotationRecordBytes * 3;
constexpr size_t kControllerRotationScratchRecordOffset =
    (kControllerRotationEncodedWorkspaceBytes +
     alignof(ControllerRotationRecord) - 1U) &
    ~(alignof(ControllerRotationRecord) - 1U);
constexpr size_t kControllerRotationWorkspaceBytes =
    kControllerRotationScratchRecordOffset + sizeof(ControllerRotationRecord);
// Includes the journal codec arena plus the coordinator's sensitive views and
// records. The latter live in caller-owned internal memory, never on the task
// stack or external PSRAM, and are scrubbed on every exit.
constexpr size_t kControllerRotationRuntimeWorkspaceBytes = 3072;
static_assert(
    (alignof(ControllerRotationRecord) &
     (alignof(ControllerRotationRecord) - 1U)) == 0,
    "controller rotation record alignment must be a power of two"
);

enum class ControllerRotationStorageStatus : uint8_t {
    Ok = 0,
    Empty,
    IoFailure,
};

class ControllerRotationBlobStore {
public:
    virtual ~ControllerRotationBlobStore() {}
    virtual ControllerRotationStorageStatus readControllerRotationSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual ControllerRotationStorageStatus writeControllerRotationSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

enum class ControllerRotationRecoveryStatus : uint8_t {
    Absent = 0,
    Verified,
    RepairRequired,
    InvalidArgument,
    StorageFailure,
    InvalidRecord,
    FutureSchema,
    DivergentGeneration,
    GenerationGap,
    SelectedSlotChanged,
    ReadbackFailure,
    TransitionRejected,
};

struct ControllerRotationRecovery {
    ControllerRotationRecoveryStatus status;
    uint8_t active_slot;
    uint8_t repair_slot;
    ControllerRotationRecord record;
};

bool controllerRotationRecordValid(const ControllerRotationRecord &record);
bool controllerRotationRecordsEqual(
    const ControllerRotationRecord &left,
    const ControllerRotationRecord &right
);
ControllerRotationStatus computeControllerRotationHash(
    const ControllerRotationRecord &current,
    const ControllerRotationRequest &request,
    uint8_t output[32]
);
ControllerRotationStatus buildControllerRotationRequest(
    const ControllerRotationRecord &current,
    const uint8_t rotation_id[16],
    const uint8_t candidate_credential_id[16],
    uint32_t candidate_key_id,
    uint64_t candidate_generation,
    ControllerRotationRequest &output
);
bool controllerRotationSuccessorValid(
    const ControllerRotationRecord &previous,
    const ControllerRotationRecord &candidate
);

ControllerRotationRecoveryStatus encodeControllerRotationRecord(
    const ControllerRotationRecord &record,
    uint8_t *output,
    size_t capacity
);

ControllerRotationRecoveryStatus decodeControllerRotationRecord(
    const uint8_t *input,
    size_t length,
    ControllerRotationRecord &output
);

ControllerRotationRecovery recoverControllerRotation(
    ControllerRotationBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity
);

ControllerRotationRecoveryStatus initializeControllerRotationMirrors(
    ControllerRotationBlobStore &store,
    const ControllerRotationRecord &genesis,
    uint8_t *workspace,
    size_t workspace_capacity
);

ControllerRotationRecoveryStatus repairControllerRotationMirror(
    ControllerRotationBlobStore &store,
    const ControllerRotationRecovery &recovery,
    uint8_t *workspace,
    size_t workspace_capacity
);

ControllerRotationRecoveryStatus commitControllerRotationSuccessor(
    ControllerRotationBlobStore &store,
    const ControllerRotationRecord &expected_current,
    const ControllerRotationRecord &candidate,
    uint8_t *workspace,
    size_t workspace_capacity
);

ControllerRotationStatus initializeControllerRotation(
    const uint8_t board_id[16],
    uint64_t controller_epoch,
    const ControllerCredentialAuthority &active,
    ControllerRotationRecord &output
);

// The exact active-generation challenge proof authorizes prepare. The
// request-transcript digest inside active_binding must bind the complete stable
// rotation request at the protocol layer.
ControllerRotationStatus prepareControllerRotation(
    const ControllerRotationRecord &current,
    const ControllerChallengeBinding &active_binding,
    const uint8_t active_proof[32],
    const ControllerRotationRequest &request,
    ControllerRotationRecord &output
);

ControllerRotationStatus provePreparedController(
    const ControllerRotationRecord &current,
    const ControllerChallengeBinding &prepared_binding,
    const uint8_t prepared_proof[32],
    ControllerRotationRecord &output
);

ControllerRotationStatus commitControllerRotation(
    const ControllerRotationRecord &current,
    ControllerRotationRecord &output
);

// Local physical pairing admission is checked by PairingClaimController.
// This distinct durable phase does not claim that a remote new-key proof ran.
ControllerRotationStatus commitPhysicalControllerReplacement(
    const ControllerRotationRecord &current,
    const ControllerRotationRequest &request,
    ControllerRotationRecord &output);

ControllerRotationStatus finalizeControllerRotation(
    const ControllerRotationRecord &current,
    ControllerRotationRecord &output
);

bool controllerCredentialMayAuthenticate(
    const ControllerRotationRecord &record,
    const ControllerCredentialAuthority &presented
);

// Role-independent projection of the durable controller authority owned by the
// active v4/v5 state root.  It deliberately excludes replay/session material;
// role adapters commit and read back that material atomically with this view.
struct ControllerAuthorityStateView {
    bool paired;
    uint8_t board_id[16];
    uint64_t controller_epoch;
    ControllerCredentialAuthority active;
};

enum class ControllerAuthorityStateStatus : uint8_t {
    Ok = 0,
    StorageFailure,
    Conflict,
    InvalidState,
};

class ControllerAuthorityStateStore {
public:
    virtual ~ControllerAuthorityStateStore() {}
    virtual ControllerAuthorityStateStatus loadControllerAuthority(
        ControllerAuthorityStateView &output
    ) = 0;
    // Must compare the complete expected view, durably commit candidate plus
    // replay/outbox invalidation, and read back before returning Ok.
    virtual ControllerAuthorityStateStatus commitControllerAuthority(
        const ControllerAuthorityStateView &expected,
        const ControllerAuthorityStateView &candidate
    ) = 0;
};

enum class ControllerRotationRuntimeStatus : uint8_t {
    Ready = 0,
    Unpaired,
    Initialized,
    ReconciledCommitted,
    InvalidArgument,
    AuthorityStateFailure,
    JournalFailure,
    IdentityMismatch,
    AuthorityCommitFailure,
};

struct ControllerRotationRuntimeResult {
    ControllerRotationRuntimeStatus status;
    ControllerRotationRecord record;
};

// Runs before any listener/radio owner.  A Committed journal is authoritative:
// it CAS-commits the new credential into the role state, readbacks it, then
// finalizes and repairs the journal.  Thus a power cut never revives retiring
// authority and never exposes a half-committed generation to the network.
ControllerRotationRuntimeResult reconcileControllerRotationRuntime(
    ControllerRotationBlobStore &journal,
    ControllerAuthorityStateStore &authority_state,
    uint8_t *workspace,
    size_t workspace_capacity
);
ControllerRotationRuntimeStatus reconcileControllerRotationRuntimeInto(
    ControllerRotationBlobStore &journal,
    ControllerAuthorityStateStore &authority_state,
    uint8_t *workspace,
    size_t workspace_capacity,
    ControllerRotationRuntimeResult &output
);

} // namespace production
} // namespace rangelink
