#include "rangelink_production/wifi_credential_journal.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kCredentialMagic[4] = {'R', 'L', 'W', 'C'};
constexpr uint8_t kJournalMagic[4] = {'R', 'L', 'W', 'J'};
constexpr uint16_t kSchema = 1;

void put16(uint8_t *output, uint16_t value) {
    output[0] = static_cast<uint8_t>(value >> 8U);
    output[1] = static_cast<uint8_t>(value);
}

void put32(uint8_t *output, uint32_t value) {
    output[0] = static_cast<uint8_t>(value >> 24U);
    output[1] = static_cast<uint8_t>(value >> 16U);
    output[2] = static_cast<uint8_t>(value >> 8U);
    output[3] = static_cast<uint8_t>(value);
}

void put64(uint8_t *output, uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
    }
}

uint16_t get16(const uint8_t *input) {
    return static_cast<uint16_t>(input[0] << 8U) | input[1];
}

uint32_t get32(const uint8_t *input) {
    return (static_cast<uint32_t>(input[0]) << 24U) |
        (static_cast<uint32_t>(input[1]) << 16U) |
        (static_cast<uint32_t>(input[2]) << 8U) | input[3];
}

uint64_t get64(const uint8_t *input) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) {
        value = (value << 8U) | input[index];
    }
    return value;
}

bool allZero(const uint8_t *input, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= input[index];
    return aggregate == 0;
}

WifiCredentialJournalRecord successor(
    const WifiCredentialJournalRecord &record,
    WifiCredentialPhase phase
) {
    WifiCredentialJournalRecord next = record;
    ++next.record_generation;
    next.phase = phase;
    return next;
}

WifiCredentialRecoveryStatus writeJournalExact(
    WifiCredentialJournalBlobStore &store,
    uint8_t slot,
    const WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t capacity
) {
    if (workspace == nullptr || capacity < kWifiCredentialWorkspaceBytes) {
        return WifiCredentialRecoveryStatus::StorageFailure;
    }
    size_t encoded = 0;
    if (encodeWifiCredentialJournal(record, workspace, capacity, encoded) !=
            WifiCredentialStorageStatus::Ok ||
        store.writeWifiCredentialJournalSlot(slot, workspace, encoded) !=
            WifiCredentialStorageStatus::Ok) {
        CryptoProvider::secureZero(workspace, capacity);
        return WifiCredentialRecoveryStatus::StorageFailure;
    }
    uint8_t *readback = workspace + kWifiCredentialJournalEncodedBytes;
    size_t readback_length = 0;
    WifiCredentialStorageStatus read = store.readWifiCredentialJournalSlot(
        slot, readback, capacity - kWifiCredentialJournalEncodedBytes,
        readback_length);
    const bool exact = read == WifiCredentialStorageStatus::Ok &&
        readback_length == encoded &&
        CryptoProvider::constantTimeEqual(workspace, readback, encoded);
    CryptoProvider::secureZero(workspace, capacity);
    return exact ? WifiCredentialRecoveryStatus::Verified
                 : WifiCredentialRecoveryStatus::StorageFailure;
}

WifiCredentialRuntimeStatus commitSuccessor(
    WifiCredentialJournalBlobStore &store,
    WifiCredentialJournalRecord &record,
    const WifiCredentialJournalRecord &next,
    uint8_t *workspace,
    size_t capacity
) {
    if (commitWifiCredentialJournalSuccessor(
            store, record, next, workspace, capacity) !=
        WifiCredentialRecoveryStatus::Verified) {
        return WifiCredentialRuntimeStatus::StorageFailure;
    }
    record = next;
    return WifiCredentialRuntimeStatus::Advanced;
}

} // namespace

bool wifiCredentialValid(const WifiCredential &credential) {
    if (credential.generation == 0 || credential.ssid_length == 0 ||
        credential.ssid_length > sizeof(credential.ssid) ||
        credential.psk_length > sizeof(credential.psk)) return false;
    if (allZero(credential.ssid, credential.ssid_length)) return false;
    for (size_t index = credential.ssid_length; index < sizeof(credential.ssid);
         ++index) if (credential.ssid[index] != 0) return false;
    for (size_t index = credential.psk_length; index < sizeof(credential.psk);
         ++index) if (credential.psk[index] != 0) return false;
    return true;
}

bool wifiCredentialJournalValid(const WifiCredentialJournalRecord &record) {
    if (record.record_generation == 0 || record.active_slot > 1 ||
        record.candidate_slot > 1 || record.active_generation == 0 ||
        record.reserved != 0) return false;
    if (record.phase == WifiCredentialPhase::ActiveOnly) {
        return record.candidate_generation == 0 &&
            record.candidate_slot == static_cast<uint8_t>(record.active_slot ^ 1U);
    }
    if (record.phase == WifiCredentialPhase::ResetPending) {
        return record.candidate_slot == static_cast<uint8_t>(record.active_slot ^ 1U);
    }
    if (record.phase != WifiCredentialPhase::CandidateStaged &&
        record.phase != WifiCredentialPhase::CandidateValidated &&
        record.phase != WifiCredentialPhase::ActiveSwitched) return false;
    return record.candidate_slot == static_cast<uint8_t>(record.active_slot ^ 1U) &&
        record.candidate_generation > record.active_generation;
}

bool wifiCredentialJournalEqual(
    const WifiCredentialJournalRecord &left,
    const WifiCredentialJournalRecord &right
) {
    return left.record_generation == right.record_generation &&
        left.phase == right.phase && left.active_slot == right.active_slot &&
        left.candidate_slot == right.candidate_slot &&
        left.reserved == right.reserved &&
        left.active_generation == right.active_generation &&
        left.candidate_generation == right.candidate_generation;
}

WifiCredentialStorageStatus encodeWifiCredential(
    const WifiCredential &credential,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (output == nullptr || capacity < kWifiCredentialEncodedBytes ||
        !wifiCredentialValid(credential)) {
        return WifiCredentialStorageStatus::InvalidArgument;
    }
    memset(output, 0, kWifiCredentialEncodedBytes);
    memcpy(output, kCredentialMagic, sizeof(kCredentialMagic));
    put16(output + 4, kSchema);
    put16(output + 6, kWifiCredentialEncodedBytes);
    put64(output + 8, credential.generation);
    output[16] = credential.ssid_length;
    output[17] = credential.psk_length;
    memcpy(output + 20, credential.ssid, sizeof(credential.ssid));
    memcpy(output + 52, credential.psk, sizeof(credential.psk));
    put32(output + 124, crc32(output, 124));
    length = kWifiCredentialEncodedBytes;
    return WifiCredentialStorageStatus::Ok;
}

WifiCredentialStorageStatus decodeWifiCredential(
    const uint8_t *input,
    size_t length,
    WifiCredential &credential
) {
    CryptoProvider::secureZero(&credential, sizeof(credential));
    if (input == nullptr || length != kWifiCredentialEncodedBytes ||
        memcmp(input, kCredentialMagic, sizeof(kCredentialMagic)) != 0 ||
        get16(input + 4) != kSchema || get16(input + 6) != length ||
        get32(input + 124) != crc32(input, 124) || input[18] != 0 ||
        input[19] != 0) return WifiCredentialStorageStatus::InvalidRecord;
    credential.generation = get64(input + 8);
    credential.ssid_length = input[16];
    credential.psk_length = input[17];
    memcpy(credential.ssid, input + 20, sizeof(credential.ssid));
    memcpy(credential.psk, input + 52, sizeof(credential.psk));
    if (!wifiCredentialValid(credential)) {
        CryptoProvider::secureZero(&credential, sizeof(credential));
        return WifiCredentialStorageStatus::InvalidRecord;
    }
    return WifiCredentialStorageStatus::Ok;
}

WifiCredentialStorageStatus encodeWifiCredentialJournal(
    const WifiCredentialJournalRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (output == nullptr || capacity < kWifiCredentialJournalEncodedBytes ||
        !wifiCredentialJournalValid(record)) {
        return WifiCredentialStorageStatus::InvalidArgument;
    }
    memset(output, 0, kWifiCredentialJournalEncodedBytes);
    memcpy(output, kJournalMagic, sizeof(kJournalMagic));
    put16(output + 4, kSchema);
    put16(output + 6, kWifiCredentialJournalEncodedBytes);
    put64(output + 8, record.record_generation);
    output[16] = static_cast<uint8_t>(record.phase);
    output[17] = record.active_slot;
    output[18] = record.candidate_slot;
    put64(output + 20, record.active_generation);
    put64(output + 28, record.candidate_generation);
    put32(output + 44, crc32(output, 44));
    length = kWifiCredentialJournalEncodedBytes;
    return WifiCredentialStorageStatus::Ok;
}

WifiCredentialStorageStatus decodeWifiCredentialJournal(
    const uint8_t *input,
    size_t length,
    WifiCredentialJournalRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr || length != kWifiCredentialJournalEncodedBytes ||
        memcmp(input, kJournalMagic, sizeof(kJournalMagic)) != 0 ||
        get16(input + 4) != kSchema || get16(input + 6) != length ||
        get32(input + 44) != crc32(input, 44) || input[19] != 0 ||
        !allZero(input + 36, 8)) {
        return WifiCredentialStorageStatus::InvalidRecord;
    }
    record.record_generation = get64(input + 8);
    record.phase = static_cast<WifiCredentialPhase>(input[16]);
    record.active_slot = input[17];
    record.candidate_slot = input[18];
    record.active_generation = get64(input + 20);
    record.candidate_generation = get64(input + 28);
    if (!wifiCredentialJournalValid(record)) {
        CryptoProvider::secureZero(&record, sizeof(record));
        return WifiCredentialStorageStatus::InvalidRecord;
    }
    return WifiCredentialStorageStatus::Ok;
}

WifiCredentialStorageStatus writeWifiCredentialWithReadback(
    WifiCredentialBlobStore &store,
    uint8_t slot,
    const WifiCredential &credential,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (slot > 1 || workspace == nullptr ||
        workspace_capacity < kWifiCredentialWorkspaceBytes) {
        return WifiCredentialStorageStatus::InvalidArgument;
    }
    size_t encoded = 0;
    WifiCredentialStorageStatus status = encodeWifiCredential(
        credential, workspace, workspace_capacity, encoded);
    if (status != WifiCredentialStorageStatus::Ok ||
        store.writeWifiCredentialSlot(slot, workspace, encoded) !=
            WifiCredentialStorageStatus::Ok) {
        CryptoProvider::secureZero(workspace, workspace_capacity);
        return WifiCredentialStorageStatus::IoFailure;
    }
    uint8_t *readback = workspace + kWifiCredentialEncodedBytes;
    size_t readback_length = 0;
    status = store.readWifiCredentialSlot(
        slot, readback, workspace_capacity - kWifiCredentialEncodedBytes,
        readback_length);
    const bool exact = status == WifiCredentialStorageStatus::Ok &&
        readback_length == encoded &&
        CryptoProvider::constantTimeEqual(workspace, readback, encoded);
    CryptoProvider::secureZero(workspace, workspace_capacity);
    return exact ? WifiCredentialStorageStatus::Ok
                 : WifiCredentialStorageStatus::ReadbackFailure;
}

WifiCredentialStorageStatus loadWifiCredential(
    WifiCredentialBlobStore &store,
    uint8_t slot,
    uint64_t expected_generation,
    WifiCredential &credential,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    CryptoProvider::secureZero(&credential, sizeof(credential));
    if (slot > 1 || expected_generation == 0 || workspace == nullptr ||
        workspace_capacity < kWifiCredentialEncodedBytes) {
        return WifiCredentialStorageStatus::InvalidArgument;
    }
    size_t length = 0;
    WifiCredentialStorageStatus status = store.readWifiCredentialSlot(
        slot, workspace, workspace_capacity, length);
    if (status == WifiCredentialStorageStatus::Ok) {
        status = decodeWifiCredential(workspace, length, credential);
    }
    CryptoProvider::secureZero(workspace, workspace_capacity);
    if (status != WifiCredentialStorageStatus::Ok) return status;
    if (credential.generation != expected_generation) {
        CryptoProvider::secureZero(&credential, sizeof(credential));
        return WifiCredentialStorageStatus::InvalidRecord;
    }
    return WifiCredentialStorageStatus::Ok;
}

WifiCredentialRecovery recoverWifiCredentialJournal(
    WifiCredentialJournalBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    WifiCredentialRecovery output = {};
    output.status = WifiCredentialRecoveryStatus::StorageFailure;
    if (workspace == nullptr || workspace_capacity < kWifiCredentialWorkspaceBytes) {
        return output;
    }
    WifiCredentialJournalRecord records[2] = {};
    bool valid[2] = {};
    bool empty[2] = {};
    for (uint8_t slot = 0; slot < 2; ++slot) {
        uint8_t *buffer = workspace + slot * kWifiCredentialJournalEncodedBytes;
        size_t length = 0;
        const WifiCredentialStorageStatus read =
            store.readWifiCredentialJournalSlot(
                slot, buffer, kWifiCredentialJournalEncodedBytes, length);
        empty[slot] = read == WifiCredentialStorageStatus::Empty;
        valid[slot] = read == WifiCredentialStorageStatus::Ok &&
            decodeWifiCredentialJournal(buffer, length, records[slot]) ==
                WifiCredentialStorageStatus::Ok;
        if (read != WifiCredentialStorageStatus::Ok && !empty[slot]) {
            CryptoProvider::secureZero(workspace, workspace_capacity);
            output.status = WifiCredentialRecoveryStatus::StorageFailure;
            return output;
        }
    }
    CryptoProvider::secureZero(workspace, workspace_capacity);
    if (!valid[0] && !valid[1]) {
        output.status = empty[0] && empty[1]
            ? WifiCredentialRecoveryStatus::Absent
            : WifiCredentialRecoveryStatus::Quarantined;
        return output;
    }
    if (valid[0] && valid[1] &&
        records[0].record_generation == records[1].record_generation &&
        !wifiCredentialJournalEqual(records[0], records[1])) {
        output.status = WifiCredentialRecoveryStatus::Quarantined;
        return output;
    }
    uint8_t authoritative = valid[1] &&
        (!valid[0] || records[1].record_generation > records[0].record_generation)
        ? 1 : 0;
    output.record = records[authoritative];
    output.authoritative_slot = authoritative;
    output.repair_slot = static_cast<uint8_t>(authoritative ^ 1U);
    output.status = valid[0] && valid[1] &&
        wifiCredentialJournalEqual(records[0], records[1])
        ? WifiCredentialRecoveryStatus::Verified
        : WifiCredentialRecoveryStatus::RepairRequired;
    CryptoProvider::secureZero(records, sizeof(records));
    return output;
}

WifiCredentialRecoveryStatus repairWifiCredentialJournalMirror(
    WifiCredentialJournalBlobStore &store,
    const WifiCredentialRecovery &recovery,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (recovery.status != WifiCredentialRecoveryStatus::RepairRequired ||
        recovery.repair_slot > 1) return WifiCredentialRecoveryStatus::Quarantined;
    if (writeJournalExact(store, recovery.repair_slot, recovery.record,
                          workspace, workspace_capacity) !=
        WifiCredentialRecoveryStatus::Verified) {
        return WifiCredentialRecoveryStatus::StorageFailure;
    }
    WifiCredentialRecovery checked = recoverWifiCredentialJournal(
        store, workspace, workspace_capacity);
    return checked.status == WifiCredentialRecoveryStatus::Verified &&
        wifiCredentialJournalEqual(checked.record, recovery.record)
        ? WifiCredentialRecoveryStatus::Verified
        : WifiCredentialRecoveryStatus::StorageFailure;
}

WifiCredentialRecoveryStatus initializeWifiCredentialJournal(
    WifiCredentialJournalBlobStore &store,
    uint8_t active_slot,
    uint64_t active_generation,
    uint8_t *workspace,
    size_t workspace_capacity,
    WifiCredentialJournalRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (active_slot > 1 || active_generation == 0) {
        return WifiCredentialRecoveryStatus::StorageFailure;
    }
    record.record_generation = 1;
    record.phase = WifiCredentialPhase::ActiveOnly;
    record.active_slot = active_slot;
    record.candidate_slot = static_cast<uint8_t>(active_slot ^ 1U);
    record.active_generation = active_generation;
    if (writeJournalExact(store, 0, record, workspace, workspace_capacity) !=
            WifiCredentialRecoveryStatus::Verified ||
        writeJournalExact(store, 1, record, workspace, workspace_capacity) !=
            WifiCredentialRecoveryStatus::Verified) {
        return WifiCredentialRecoveryStatus::StorageFailure;
    }
    return WifiCredentialRecoveryStatus::Verified;
}

WifiCredentialRecoveryStatus commitWifiCredentialJournalSuccessor(
    WifiCredentialJournalBlobStore &store,
    const WifiCredentialJournalRecord &current,
    const WifiCredentialJournalRecord &candidate,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (!wifiCredentialJournalValid(current) ||
        !wifiCredentialJournalValid(candidate) ||
        candidate.record_generation != current.record_generation + 1U) {
        return WifiCredentialRecoveryStatus::Quarantined;
    }
    WifiCredentialRecovery recovered = recoverWifiCredentialJournal(
        store, workspace, workspace_capacity);
    if (recovered.status == WifiCredentialRecoveryStatus::RepairRequired) {
        if (repairWifiCredentialJournalMirror(
                store, recovered, workspace, workspace_capacity) !=
            WifiCredentialRecoveryStatus::Verified) {
            return WifiCredentialRecoveryStatus::StorageFailure;
        }
        recovered = recoverWifiCredentialJournal(
            store, workspace, workspace_capacity);
    }
    if (recovered.status != WifiCredentialRecoveryStatus::Verified ||
        !wifiCredentialJournalEqual(recovered.record, current)) {
        return WifiCredentialRecoveryStatus::Quarantined;
    }
    const uint8_t target = static_cast<uint8_t>(
        recovered.authoritative_slot ^ 1U);
    if (writeJournalExact(store, target, candidate, workspace,
                          workspace_capacity) !=
        WifiCredentialRecoveryStatus::Verified) {
        return WifiCredentialRecoveryStatus::StorageFailure;
    }
    WifiCredentialRecovery after = recoverWifiCredentialJournal(
        store, workspace, workspace_capacity);
    if ((after.status != WifiCredentialRecoveryStatus::RepairRequired &&
         after.status != WifiCredentialRecoveryStatus::Verified) ||
        !wifiCredentialJournalEqual(after.record, candidate)) {
        return WifiCredentialRecoveryStatus::StorageFailure;
    }
    if (after.status == WifiCredentialRecoveryStatus::RepairRequired &&
        repairWifiCredentialJournalMirror(
            store, after, workspace, workspace_capacity) !=
            WifiCredentialRecoveryStatus::Verified) {
        return WifiCredentialRecoveryStatus::StorageFailure;
    }
    return WifiCredentialRecoveryStatus::Verified;
}

WifiCredentialRuntimeStatus bootstrapWifiCredentialRuntime(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    const WifiCredential &legacy_active,
    uint8_t *workspace,
    size_t workspace_capacity,
    WifiCredentialJournalRecord &record
) {
    if (!wifiCredentialValid(legacy_active) || workspace == nullptr ||
        workspace_capacity < kWifiCredentialWorkspaceBytes) {
        return WifiCredentialRuntimeStatus::InvalidArgument;
    }
    WifiCredentialRecovery recovered = recoverWifiCredentialJournal(
        journal_store, workspace, workspace_capacity);
    if (recovered.status != WifiCredentialRecoveryStatus::Absent) {
        return recovered.status == WifiCredentialRecoveryStatus::Quarantined
            ? WifiCredentialRuntimeStatus::Quarantined
            : WifiCredentialRuntimeStatus::InvalidState;
    }
    const uint8_t slot = static_cast<uint8_t>(legacy_active.generation & 1U);
    if (writeWifiCredentialWithReadback(
            credential_store, slot, legacy_active, workspace,
            workspace_capacity) != WifiCredentialStorageStatus::Ok ||
        initializeWifiCredentialJournal(
            journal_store, slot, legacy_active.generation, workspace,
            workspace_capacity, record) !=
            WifiCredentialRecoveryStatus::Verified) {
        return WifiCredentialRuntimeStatus::StorageFailure;
    }
    return WifiCredentialRuntimeStatus::Advanced;
}

WifiCredentialRuntimeStatus reconcileWifiCredentialRuntime(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    uint8_t *workspace,
    size_t workspace_capacity,
    WifiCredentialJournalRecord &record,
    WifiCredential &active
) {
    CryptoProvider::secureZero(&active, sizeof(active));
    WifiCredentialRecovery recovered = recoverWifiCredentialJournal(
        journal_store, workspace, workspace_capacity);
    if (recovered.status == WifiCredentialRecoveryStatus::RepairRequired) {
        if (repairWifiCredentialJournalMirror(
                journal_store, recovered, workspace, workspace_capacity) !=
            WifiCredentialRecoveryStatus::Verified) {
            return WifiCredentialRuntimeStatus::StorageFailure;
        }
        recovered = recoverWifiCredentialJournal(
            journal_store, workspace, workspace_capacity);
    }
    if (recovered.status != WifiCredentialRecoveryStatus::Verified) {
        return recovered.status == WifiCredentialRecoveryStatus::Quarantined
            ? WifiCredentialRuntimeStatus::Quarantined
            : recovered.status == WifiCredentialRecoveryStatus::Absent
                ? WifiCredentialRuntimeStatus::InvalidState
                : WifiCredentialRuntimeStatus::StorageFailure;
    }
    record = recovered.record;
    if (record.phase == WifiCredentialPhase::ResetPending) {
        if (credential_store.eraseWifiCredentialSlot(0) !=
                WifiCredentialStorageStatus::Ok ||
            credential_store.eraseWifiCredentialSlot(1) !=
                WifiCredentialStorageStatus::Ok) {
            return WifiCredentialRuntimeStatus::CleanupPending;
        }
        // The reset tombstone remains authoritative until the legacy v4 Wi-Fi
        // mirror is durably cleared by the platform owner. Only then may the
        // journal itself be erased; otherwise a power cut could bootstrap the
        // old legacy credential back into a new journal.
        return WifiCredentialRuntimeStatus::CleanupPending;
    }
    uint8_t active_slot = record.active_slot;
    uint64_t active_generation = record.active_generation;
    if (record.phase == WifiCredentialPhase::ActiveSwitched) {
        active_slot = record.candidate_slot;
        active_generation = record.candidate_generation;
    }
    if (loadWifiCredential(
            credential_store, active_slot, active_generation, active,
            workspace, workspace_capacity) != WifiCredentialStorageStatus::Ok) {
        return WifiCredentialRuntimeStatus::Quarantined;
    }
    if (record.phase == WifiCredentialPhase::ActiveSwitched) {
        if (credential_store.eraseWifiCredentialSlot(record.active_slot) !=
            WifiCredentialStorageStatus::Ok) {
            return WifiCredentialRuntimeStatus::CleanupPending;
        }
        WifiCredentialJournalRecord next = successor(
            record, WifiCredentialPhase::ActiveOnly);
        next.active_slot = record.candidate_slot;
        next.active_generation = record.candidate_generation;
        next.candidate_slot = static_cast<uint8_t>(next.active_slot ^ 1U);
        next.candidate_generation = 0;
        const WifiCredentialRuntimeStatus status = commitSuccessor(
            journal_store, record, next, workspace, workspace_capacity);
        return status == WifiCredentialRuntimeStatus::Advanced
            ? WifiCredentialRuntimeStatus::Ready : status;
    }
    return record.phase == WifiCredentialPhase::ActiveOnly
        ? WifiCredentialRuntimeStatus::Ready
        : WifiCredentialRuntimeStatus::CandidatePending;
}

WifiCredentialRuntimeStatus stageWifiCredentialCandidate(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record,
    const WifiCredential &candidate,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (record.phase != WifiCredentialPhase::ActiveOnly ||
        !wifiCredentialValid(candidate) ||
        candidate.generation <= record.active_generation) {
        return WifiCredentialRuntimeStatus::InvalidState;
    }
    if (writeWifiCredentialWithReadback(
            credential_store, record.candidate_slot, candidate, workspace,
            workspace_capacity) != WifiCredentialStorageStatus::Ok) {
        return WifiCredentialRuntimeStatus::StorageFailure;
    }
    WifiCredentialJournalRecord next = successor(
        record, WifiCredentialPhase::CandidateStaged);
    next.candidate_generation = candidate.generation;
    return commitSuccessor(
        journal_store, record, next, workspace, workspace_capacity);
}

WifiCredentialRuntimeStatus markWifiCredentialCandidateValidated(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (record.phase != WifiCredentialPhase::CandidateStaged) {
        return WifiCredentialRuntimeStatus::InvalidState;
    }
    WifiCredentialJournalRecord next = successor(
        record, WifiCredentialPhase::CandidateValidated);
    return commitSuccessor(
        journal_store, record, next, workspace, workspace_capacity);
}

WifiCredentialRuntimeStatus activateWifiCredentialCandidate(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (record.phase != WifiCredentialPhase::CandidateValidated) {
        return WifiCredentialRuntimeStatus::InvalidState;
    }
    WifiCredentialJournalRecord next = successor(
        record, WifiCredentialPhase::ActiveSwitched);
    WifiCredentialRuntimeStatus status = commitSuccessor(
        journal_store, record, next, workspace, workspace_capacity);
    if (status != WifiCredentialRuntimeStatus::Advanced) return status;
    if (credential_store.eraseWifiCredentialSlot(record.active_slot) !=
        WifiCredentialStorageStatus::Ok) {
        return WifiCredentialRuntimeStatus::CleanupPending;
    }
    next = successor(record, WifiCredentialPhase::ActiveOnly);
    next.active_slot = record.candidate_slot;
    next.active_generation = record.candidate_generation;
    next.candidate_slot = static_cast<uint8_t>(next.active_slot ^ 1U);
    next.candidate_generation = 0;
    return commitSuccessor(
        journal_store, record, next, workspace, workspace_capacity);
}

WifiCredentialRuntimeStatus abandonWifiCredentialCandidate(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (record.phase != WifiCredentialPhase::CandidateStaged &&
        record.phase != WifiCredentialPhase::CandidateValidated) {
        return WifiCredentialRuntimeStatus::InvalidState;
    }
    if (credential_store.eraseWifiCredentialSlot(record.candidate_slot) !=
        WifiCredentialStorageStatus::Ok) {
        return WifiCredentialRuntimeStatus::CleanupPending;
    }
    WifiCredentialJournalRecord next = successor(
        record, WifiCredentialPhase::ActiveOnly);
    next.candidate_generation = 0;
    return commitSuccessor(
        journal_store, record, next, workspace, workspace_capacity);
}

WifiCredentialRuntimeStatus clearWifiCredentialRuntime(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (!wifiCredentialJournalValid(record)) {
        return WifiCredentialRuntimeStatus::InvalidState;
    }
    // A second physical attempt resumes a durably pending reset after a
    // transient erase/mirror failure. Do not advance or replace that intent.
    if (record.phase != WifiCredentialPhase::ResetPending) {
        WifiCredentialJournalRecord next = successor(
            record, WifiCredentialPhase::ResetPending);
        const WifiCredentialRuntimeStatus committed = commitSuccessor(
            journal_store, record, next, workspace, workspace_capacity);
        if (committed != WifiCredentialRuntimeStatus::Advanced) return committed;
    }
    if (credential_store.eraseWifiCredentialSlot(0) !=
            WifiCredentialStorageStatus::Ok ||
        credential_store.eraseWifiCredentialSlot(1) !=
            WifiCredentialStorageStatus::Ok) {
        return WifiCredentialRuntimeStatus::CleanupPending;
    }
    return WifiCredentialRuntimeStatus::Advanced;
}

WifiCredentialRuntimeStatus finalizeWifiCredentialReset(
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiCredentialJournalRecord &record
) {
    if (record.phase != WifiCredentialPhase::ResetPending) {
        return WifiCredentialRuntimeStatus::InvalidState;
    }
    if (credential_store.eraseWifiCredentialSlot(0) !=
            WifiCredentialStorageStatus::Ok ||
        credential_store.eraseWifiCredentialSlot(1) !=
            WifiCredentialStorageStatus::Ok ||
        journal_store.eraseWifiCredentialJournalSlot(0) !=
            WifiCredentialStorageStatus::Ok ||
        journal_store.eraseWifiCredentialJournalSlot(1) !=
            WifiCredentialStorageStatus::Ok) {
        return WifiCredentialRuntimeStatus::CleanupPending;
    }
    CryptoProvider::secureZero(&record, sizeof(record));
    return WifiCredentialRuntimeStatus::Advanced;
}

} // namespace production
} // namespace rangelink
