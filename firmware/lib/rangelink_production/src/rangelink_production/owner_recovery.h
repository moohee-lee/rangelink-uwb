#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/controller_rotation.h"
#include "rangelink_production/persistent_state.h"
#include "protocol_contract.hpp"

namespace rangelink {
namespace production {

constexpr uint8_t kOwnerRecoveryMaximumFailures =
    rangelink::protocol::kLanOwnerRecoveryMaximumFailures;
constexpr uint16_t kOwnerRecoverySchemaVersion = 1;
constexpr size_t kOwnerRecoveryRecordBytes = 236;
constexpr size_t kOwnerRecoveryEncodedWorkspaceBytes =
    kOwnerRecoveryRecordBytes * 3;
constexpr const char *kOwnerRecoveryProofDomain =
    rangelink::protocol::kLanOwnerRecoveryProofDomain;

enum class OwnerRecoveryPhase : uint8_t {
    Closed = 0,
    WindowOpen,
    Authorized,
    Locked,
    Finalized,
};

struct OwnerRecoveryRecord {
    uint64_t record_generation;
    uint8_t board_id[16];
    uint8_t recovery_spki_sha256[32];
    OwnerRecoveryPhase phase;
    uint8_t failed_attempts;
    uint64_t window_generation;
    uint8_t challenge_nonce[16];
    uint8_t request_id[16];
    uint8_t request_digest[32];
    uint64_t prior_board_epoch;
    uint64_t next_board_epoch;
    uint64_t prior_controller_epoch;
    uint64_t next_controller_epoch;
    ControllerCredentialAuthority candidate;
};

constexpr size_t kOwnerRecoveryScratchRecordOffset =
    (kOwnerRecoveryEncodedWorkspaceBytes + alignof(OwnerRecoveryRecord) - 1U) &
    ~(alignof(OwnerRecoveryRecord) - 1U);
constexpr size_t kOwnerRecoveryWorkspaceBytes =
    kOwnerRecoveryScratchRecordOffset + sizeof(OwnerRecoveryRecord);
constexpr size_t kOwnerRecoveryRuntimeWorkspaceBytes = 4096;
static_assert(
    (alignof(OwnerRecoveryRecord) & (alignof(OwnerRecoveryRecord) - 1U)) == 0,
    "owner recovery record alignment must be a power of two"
);

struct OwnerRecoveryRequest {
    uint8_t request_id[16];
    uint64_t window_generation;
    uint8_t challenge_nonce[16];
    uint64_t prior_board_epoch;
    uint64_t next_board_epoch;
    uint64_t prior_controller_epoch;
    uint64_t next_controller_epoch;
    ControllerCredentialAuthority candidate;
    uint8_t recovery_public_key[65];
    uint8_t signature[64];
};

enum class OwnerRecoveryStatus : uint8_t {
    Advanced = 0,
    Idempotent,
    AuthenticationFailureRecorded,
    Locked,
    InvalidArgument,
    InvalidState,
    InvalidRecord,
    GenerationExhausted,
    CryptoFailure,
    StateMutationFailure,
};

enum class OwnerRecoveryStorageStatus : uint8_t {
    Ok = 0,
    Empty,
    IoFailure,
};

class OwnerRecoveryBlobStore {
public:
    virtual ~OwnerRecoveryBlobStore() {}
    virtual OwnerRecoveryStorageStatus readOwnerRecoverySlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) = 0;
    virtual OwnerRecoveryStorageStatus writeOwnerRecoverySlot(
        uint8_t slot, const uint8_t *input, size_t length) = 0;
};

enum class OwnerRecoveryJournalStatus : uint8_t {
    Verified = 0,
    Absent,
    RepairRequired,
    Divergent,
    Corrupt,
    StorageFailure,
    InvalidArgument,
    FutureSchema,
    GenerationGap,
    SelectedSlotChanged,
    ReadbackFailure,
    TransitionRejected,
};

struct OwnerRecoveryJournalResult {
    OwnerRecoveryJournalStatus status;
    OwnerRecoveryRecord record;
    uint8_t active_slot;
    uint8_t repair_slot;
};

bool ownerRecoveryRecordValid(const OwnerRecoveryRecord &record);
bool ownerRecoveryRecordsEqual(
    const OwnerRecoveryRecord &left,
    const OwnerRecoveryRecord &right
);

bool ownerRecoverySuccessorValid(
    const OwnerRecoveryRecord &previous,
    const OwnerRecoveryRecord &candidate
);

OwnerRecoveryStatus encodeOwnerRecoveryRecord(
    const OwnerRecoveryRecord &record,
    uint8_t *output,
    size_t capacity
);

OwnerRecoveryStatus decodeOwnerRecoveryRecord(
    const uint8_t *encoded,
    size_t length,
    OwnerRecoveryRecord &output
);

OwnerRecoveryJournalResult recoverOwnerRecoveryJournal(
    OwnerRecoveryBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity
);

OwnerRecoveryJournalStatus initializeOwnerRecoveryMirrors(
    OwnerRecoveryBlobStore &store,
    const OwnerRecoveryRecord &initial,
    uint8_t *workspace,
    size_t workspace_capacity
);

OwnerRecoveryJournalStatus commitOwnerRecoverySuccessor(
    OwnerRecoveryBlobStore &store,
    const OwnerRecoveryRecord &expected,
    const OwnerRecoveryRecord &candidate,
    uint8_t *workspace,
    size_t workspace_capacity
);

OwnerRecoveryJournalStatus repairOwnerRecoveryMirror(
    OwnerRecoveryBlobStore &store,
    const OwnerRecoveryJournalResult &recovery,
    uint8_t *workspace,
    size_t workspace_capacity
);

OwnerRecoveryStatus initializeOwnerRecovery(
    const uint8_t board_id[16],
    const uint8_t recovery_spki_sha256[32],
    OwnerRecoveryRecord &output
);

OwnerRecoveryStatus openOwnerRecoveryWindow(
    const OwnerRecoveryRecord &current,
    const uint8_t challenge_nonce[16],
    uint64_t prior_board_epoch,
    uint64_t prior_controller_epoch,
    OwnerRecoveryRecord &output
);

// A reboot never preserves an open physical window. This transition retains
// the persistent failure counter and window generation but destroys the nonce.
OwnerRecoveryStatus closeInterruptedOwnerRecoveryWindow(
    const OwnerRecoveryRecord &current,
    OwnerRecoveryRecord &output
);

OwnerRecoveryStatus computeOwnerRecoveryRequestDigest(
    const uint8_t board_id[16],
    const OwnerRecoveryRequest &request,
    uint8_t output[32]
);

// Cryptographic failures return AuthenticationFailureRecorded together with a
// valid successor that the caller must durably commit before replying. The
// fifth failure produces a Locked successor and cannot be reset by reboot.
OwnerRecoveryStatus authorizeOwnerRecovery(
    const OwnerRecoveryRecord &current,
    const OwnerRecoveryRequest &request,
    OwnerRecoveryRecord &output
);

// Produces the exact post-recovery v4 state. Immutable board identity,
// provisioning, OTA and Wi-Fi roots are retained; controller/replay/result
// state is replaced and every phone registration is privacy-scrubbed/revoked.
OwnerRecoveryStatus buildOwnerRecoveredPersistentState(
    const PersistentState &current,
    const OwnerRecoveryRecord &authorized,
    PersistentState &output
);

OwnerRecoveryStatus applyOwnerRecoveredPersistentStateInPlace(
    PersistentState &state,
    const OwnerRecoveryRecord &authorized
);

bool ownerRecoveredPersistentStateMatches(
    const PersistentState &state,
    const OwnerRecoveryRecord &authorized
);

OwnerRecoveryStatus finalizeOwnerRecovery(
    const OwnerRecoveryRecord &authorized,
    OwnerRecoveryRecord &output
);

// Replaces a stable/finalized controller journal only after an independently
// verified owner record has crossed Authorized. The request ID/digest remain
// as terminal evidence while every old/prepared/retiring credential is absent.
OwnerRecoveryJournalStatus applyOwnerRecoveryToControllerRotation(
    ControllerRotationBlobStore &store,
    const OwnerRecoveryRecord &authorized,
    uint8_t *workspace,
    size_t workspace_capacity,
    ControllerRotationRecord &output
);

enum class OwnerRecoveryRuntimeStatus : uint8_t {
    Ready = 0,
    Initialized,
    InterruptedWindowClosed,
    AuthorityCommittedRestartRequired,
    FinalizedRestartRequired,
    InvalidArgument,
    JournalFailure,
    IdentityMismatch,
    StateCommitFailure,
    ControllerCommitFailure,
};

struct OwnerRecoveryRuntimeResult {
    OwnerRecoveryRuntimeStatus status;
    OwnerRecoveryRecord record;
};

// Runs before controller rotation and every radio/listener. Authorized is the
// write-ahead authority: controller journal, v4 state and finalization are
// advanced in that order and each boundary is idempotently resumed on boot.
OwnerRecoveryRuntimeResult reconcileOwnerRecoveryRuntime(
    OwnerRecoveryBlobStore &owner_store,
    ControllerRotationBlobStore &controller_store,
    AtomicPersistentStore &atomic_state_store,
    StateBlobStore &state_blob_store,
    PersistentState &state,
    const uint8_t recovery_spki_sha256[32],
    uint8_t *workspace,
    size_t workspace_capacity
);

} // namespace production
} // namespace rangelink
