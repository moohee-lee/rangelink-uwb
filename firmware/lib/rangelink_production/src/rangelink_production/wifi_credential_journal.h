#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {

enum class WifiCredentialPhase : uint8_t {
    ActiveOnly = 1,
    CandidateStaged = 2,
    CandidateValidated = 3,
    ActiveSwitched = 4,
    ResetPending = 5,
};

enum class WifiCredentialFailure : uint8_t {
    None = 0,
    AuthFailed,
    SsidNotFound,
    DhcpTimeout,
    NetworkUnreachable,
    StorageError,
    InternalRetry,
};

struct WifiCredential {
    uint64_t generation;
    uint8_t ssid_length;
    uint8_t psk_length;
    uint8_t ssid[kPersistentWifiSsidMaximumBytes];
    uint8_t psk[kPersistentWifiPskMaximumBytes];
};

struct WifiCredentialJournalRecord {
    uint64_t record_generation;
    WifiCredentialPhase phase;
    uint8_t active_slot;
    uint8_t candidate_slot;
    uint8_t reserved;
    uint64_t active_generation;
    uint64_t candidate_generation;
};

constexpr size_t kWifiCredentialEncodedBytes = 128;
constexpr size_t kWifiCredentialJournalEncodedBytes = 48;
constexpr size_t kWifiCredentialWorkspaceBytes = 256;
constexpr size_t kWifiSetupSecretMaximumBytes = 32;
constexpr size_t kWifiSetupSecretMinimumBytes = 16;

enum class WifiCredentialStorageStatus : uint8_t {
    Ok = 0,
    Empty,
    InvalidArgument,
    InvalidRecord,
    IoFailure,
    ReadbackFailure,
    DivergentSlots,
};

class WifiCredentialBlobStore {
public:
    virtual ~WifiCredentialBlobStore() {}
    virtual WifiCredentialStorageStatus readWifiCredentialSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) = 0;
    virtual WifiCredentialStorageStatus writeWifiCredentialSlot(
        uint8_t slot, const uint8_t *input, size_t length) = 0;
    virtual WifiCredentialStorageStatus eraseWifiCredentialSlot(uint8_t slot) = 0;
};

class WifiCredentialJournalBlobStore {
public:
    virtual ~WifiCredentialJournalBlobStore() {}
    virtual WifiCredentialStorageStatus readWifiCredentialJournalSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) = 0;
    virtual WifiCredentialStorageStatus writeWifiCredentialJournalSlot(
        uint8_t slot, const uint8_t *input, size_t length) = 0;
    virtual WifiCredentialStorageStatus eraseWifiCredentialJournalSlot(
        uint8_t slot) = 0;
};

class WifiSetupSecretStore {
public:
    virtual ~WifiSetupSecretStore() {}
    virtual WifiCredentialStorageStatus readWifiSetupSecret(
        uint8_t *output, size_t capacity, size_t &length) = 0;
};

enum class WifiCredentialRecoveryStatus : uint8_t {
    Verified = 0,
    Absent,
    RepairRequired,
    StorageFailure,
    Quarantined,
};

struct WifiCredentialRecovery {
    WifiCredentialRecoveryStatus status;
    WifiCredentialJournalRecord record;
    uint8_t authoritative_slot;
    uint8_t repair_slot;
};

bool wifiCredentialValid(const WifiCredential &credential);
bool wifiCredentialJournalValid(const WifiCredentialJournalRecord &record);
bool wifiCredentialJournalEqual(
    const WifiCredentialJournalRecord &left,
    const WifiCredentialJournalRecord &right);

WifiCredentialStorageStatus encodeWifiCredential(
    const WifiCredential &credential,
    uint8_t *output,
    size_t capacity,
    size_t &length);
WifiCredentialStorageStatus decodeWifiCredential(
    const uint8_t *input,
    size_t length,
    WifiCredential &credential);
WifiCredentialStorageStatus encodeWifiCredentialJournal(
    const WifiCredentialJournalRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &length);
WifiCredentialStorageStatus decodeWifiCredentialJournal(
    const uint8_t *input,
    size_t length,
    WifiCredentialJournalRecord &record);

WifiCredentialStorageStatus writeWifiCredentialWithReadback(
    WifiCredentialBlobStore &store,
    uint8_t slot,
    const WifiCredential &credential,
    uint8_t *workspace,
    size_t workspace_capacity);
WifiCredentialStorageStatus loadWifiCredential(
    WifiCredentialBlobStore &store,
    uint8_t slot,
    uint64_t expected_generation,
    WifiCredential &credential,
    uint8_t *workspace,
    size_t workspace_capacity);

WifiCredentialRecovery recoverWifiCredentialJournal(
    WifiCredentialJournalBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity);
WifiCredentialRecoveryStatus repairWifiCredentialJournalMirror(
    WifiCredentialJournalBlobStore &store,
    const WifiCredentialRecovery &recovery,
    uint8_t *workspace,
    size_t workspace_capacity);
WifiCredentialRecoveryStatus initializeWifiCredentialJournal(
    WifiCredentialJournalBlobStore &store,
    uint8_t active_slot,
    uint64_t active_generation,
    uint8_t *workspace,
    size_t workspace_capacity,
    WifiCredentialJournalRecord &record);
WifiCredentialRecoveryStatus commitWifiCredentialJournalSuccessor(
    WifiCredentialJournalBlobStore &store,
    const WifiCredentialJournalRecord &current,
    const WifiCredentialJournalRecord &candidate,
    uint8_t *workspace,
    size_t workspace_capacity);

enum class WifiCredentialRuntimeStatus : uint8_t {
    Ready = 0,
    Advanced,
    CandidatePending,
    CleanupPending,
    InvalidArgument,
    InvalidState,
    StorageFailure,
    Quarantined,
};

WifiCredentialRuntimeStatus bootstrapWifiCredentialRuntime(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    const WifiCredential &legacy_active,
    uint8_t *workspace,
    size_t workspace_capacity,
    WifiCredentialJournalRecord &record);
WifiCredentialRuntimeStatus reconcileWifiCredentialRuntime(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    uint8_t *workspace,
    size_t workspace_capacity,
    WifiCredentialJournalRecord &record,
    WifiCredential &active);
WifiCredentialRuntimeStatus stageWifiCredentialCandidate(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record,
    const WifiCredential &candidate,
    uint8_t *workspace,
    size_t workspace_capacity);
WifiCredentialRuntimeStatus markWifiCredentialCandidateValidated(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity);
WifiCredentialRuntimeStatus activateWifiCredentialCandidate(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity);
WifiCredentialRuntimeStatus abandonWifiCredentialCandidate(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity);
WifiCredentialRuntimeStatus clearWifiCredentialRuntime(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity);
WifiCredentialRuntimeStatus finalizeWifiCredentialReset(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record);

} // namespace production
} // namespace rangelink
