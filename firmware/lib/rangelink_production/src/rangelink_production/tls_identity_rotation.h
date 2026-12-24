#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

enum class TlsIdentityRotationPhase : uint8_t {
    ActiveOld = 0,
    StagedNew,
    ProbeNew,
    NewAuthenticated,
    GraceOld,
    Finalized,
};

struct TlsIdentityDescriptor {
    uint64_t generation;
    uint8_t certificate_sha256[32];
    uint8_t spki_sha256[32];
    uint8_t private_key_sha256[32];
    uint64_t not_before_epoch_ms;
    uint64_t not_after_epoch_ms;
};

struct TlsIdentityRotationRecord {
    uint64_t record_generation;
    uint8_t board_id[16];
    TlsIdentityRotationPhase phase;
    TlsIdentityDescriptor active;
    TlsIdentityDescriptor prepared;
    TlsIdentityDescriptor retiring;
    uint8_t rotation_id[16];
    uint8_t rotation_hash[32];
    uint64_t probe_deadline_epoch_ms;
    uint64_t grace_deadline_epoch_ms;
    uint8_t terminal_rotation_id[16];
    uint8_t terminal_rotation_hash[32];
};

struct TlsIdentityRotationManifest {
    uint8_t board_id[16];
    uint8_t rotation_id[16];
    uint64_t from_generation;
    TlsIdentityDescriptor candidate;
    uint64_t activation_not_before_epoch_ms;
    uint64_t activation_not_after_epoch_ms;
    uint8_t rotation_hash[32];
    uint8_t vendor_signature[64];
};

enum class TlsIdentityRotationStatus : uint8_t {
    Advanced = 0,
    Idempotent,
    InvalidArgument,
    InvalidState,
    InvalidRecord,
    AuthenticationFailure,
    GenerationExhausted,
    TimeUntrusted,
    CertificateRejected,
    TransactionConflict,
};

constexpr uint16_t kTlsIdentityRotationSchemaVersion = 1;
constexpr size_t kTlsIdentityRotationRecordBytes = 512;
constexpr size_t kTlsIdentityRotationEncodedWorkspaceBytes =
    kTlsIdentityRotationRecordBytes * 3;
constexpr size_t kTlsIdentityRotationScratchRecordOffset =
    (kTlsIdentityRotationEncodedWorkspaceBytes +
     alignof(TlsIdentityRotationRecord) - 1U) &
    ~(alignof(TlsIdentityRotationRecord) - 1U);
constexpr size_t kTlsIdentityRotationWorkspaceBytes =
    kTlsIdentityRotationScratchRecordOffset +
    sizeof(TlsIdentityRotationRecord);

enum class TlsIdentityRotationStorageStatus : uint8_t {
    Ok = 0,
    Empty,
    IoFailure,
};

class TlsIdentityRotationBlobStore {
public:
    virtual ~TlsIdentityRotationBlobStore() {}
    virtual TlsIdentityRotationStorageStatus readTlsIdentityRotationSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) = 0;
    virtual TlsIdentityRotationStorageStatus writeTlsIdentityRotationSlot(
        uint8_t slot, const uint8_t *input, size_t length) = 0;
};

enum class TlsIdentityRotationRecoveryStatus : uint8_t {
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

struct TlsIdentityRotationRecovery {
    TlsIdentityRotationRecoveryStatus status;
    TlsIdentityRotationRecord record;
    uint8_t active_slot;
    uint8_t repair_slot;
};

bool tlsIdentityDescriptorValid(const TlsIdentityDescriptor &descriptor);
bool tlsIdentityRotationRecordValid(const TlsIdentityRotationRecord &record);
bool tlsIdentityRotationRecordsEqual(
    const TlsIdentityRotationRecord &left,
    const TlsIdentityRotationRecord &right);
bool tlsIdentityRotationSuccessorValid(
    const TlsIdentityRotationRecord &previous,
    const TlsIdentityRotationRecord &candidate);

TlsIdentityRotationStatus computeTlsIdentityRotationManifestHash(
    const TlsIdentityRotationManifest &manifest,
    uint8_t output[32]);
TlsIdentityRotationStatus initializeTlsIdentityRotation(
    const uint8_t board_id[16],
    const TlsIdentityDescriptor &active,
    TlsIdentityRotationRecord &output);
TlsIdentityRotationStatus stageTlsIdentityRotation(
    const TlsIdentityRotationRecord &current,
    const TlsIdentityRotationManifest &manifest,
    const uint8_t vendor_public_key[65],
    bool certificate_and_key_verified,
    TlsIdentityRotationRecord &output);
TlsIdentityRotationStatus beginTlsIdentityProbe(
    const TlsIdentityRotationRecord &current,
    uint64_t trusted_epoch_ms,
    uint64_t probe_deadline_epoch_ms,
    TlsIdentityRotationRecord &output);
TlsIdentityRotationStatus markTlsIdentityAuthenticated(
    const TlsIdentityRotationRecord &current,
    const uint8_t observed_leaf_sha256[32],
    TlsIdentityRotationRecord &output);
TlsIdentityRotationStatus prepareTlsIdentityGrace(
    const TlsIdentityRotationRecord &current,
    uint64_t trusted_epoch_ms,
    uint64_t grace_deadline_epoch_ms,
    TlsIdentityRotationRecord &output);
TlsIdentityRotationStatus activateTlsIdentityGrace(
    const TlsIdentityRotationRecord &current,
    uint64_t trusted_epoch_ms,
    uint64_t grace_deadline_epoch_ms,
    TlsIdentityRotationRecord &output);
TlsIdentityRotationStatus recoverActivatedTlsIdentityGrace(
    const TlsIdentityRotationRecord &current,
    TlsIdentityRotationRecord &output);
TlsIdentityRotationStatus finalizeTlsIdentityRotation(
    const TlsIdentityRotationRecord &current,
    uint64_t trusted_epoch_ms,
    TlsIdentityRotationRecord &output);
TlsIdentityRotationStatus abortUnprovenTlsIdentityRotation(
    const TlsIdentityRotationRecord &current,
    TlsIdentityRotationRecord &output);

TlsIdentityRotationRecoveryStatus encodeTlsIdentityRotationRecord(
    const TlsIdentityRotationRecord &record,
    uint8_t *output,
    size_t capacity);
TlsIdentityRotationRecoveryStatus decodeTlsIdentityRotationRecord(
    const uint8_t *input,
    size_t length,
    TlsIdentityRotationRecord &output);
TlsIdentityRotationRecovery recoverTlsIdentityRotation(
    TlsIdentityRotationBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity);
// Production callers use the explicit output form so a returned recovery
// record never creates a second task-stack temporary.  `output` must not alias
// the codec workspace.
TlsIdentityRotationRecoveryStatus recoverTlsIdentityRotationInto(
    TlsIdentityRotationBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity,
    TlsIdentityRotationRecovery &output);
TlsIdentityRotationRecoveryStatus initializeTlsIdentityRotationMirrors(
    TlsIdentityRotationBlobStore &store,
    const TlsIdentityRotationRecord &initial,
    uint8_t *workspace,
    size_t workspace_capacity);
TlsIdentityRotationRecoveryStatus repairTlsIdentityRotationMirror(
    TlsIdentityRotationBlobStore &store,
    const TlsIdentityRotationRecovery &recovery,
    uint8_t *workspace,
    size_t workspace_capacity);
TlsIdentityRotationRecoveryStatus commitTlsIdentityRotationSuccessor(
    TlsIdentityRotationBlobStore &store,
    const TlsIdentityRotationRecord &expected,
    const TlsIdentityRotationRecord &candidate,
    uint8_t *workspace,
    size_t workspace_capacity);

} // namespace production
} // namespace rangelink
