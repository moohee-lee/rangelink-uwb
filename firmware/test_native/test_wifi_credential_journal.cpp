#include "test_support.h"

#include <string.h>
#include <new>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/wifi_credential_journal.h"
#include "rangelink_production/platform_wifi.h"

using namespace rangelink::production;

namespace {

class WifiStore final : public WifiCredentialBlobStore,
                        public WifiCredentialJournalBlobStore {
public:
    uint8_t credentials[2][kWifiCredentialEncodedBytes] = {};
    size_t credential_lengths[2] = {};
    uint8_t journals[2][kWifiCredentialJournalEncodedBytes] = {};
    size_t journal_lengths[2] = {};
    unsigned journal_write_failure = 0;
    unsigned journal_write_count = 0;
    unsigned credential_erase_failure = 0;
    unsigned journal_erase_failure = 0;

    WifiCredentialStorageStatus readWifiCredentialSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        length = 0;
        if (slot > 1 || output == nullptr) {
            return WifiCredentialStorageStatus::IoFailure;
        }
        if (credential_lengths[slot] == 0) {
            return WifiCredentialStorageStatus::Empty;
        }
        if (capacity < credential_lengths[slot]) {
            return WifiCredentialStorageStatus::IoFailure;
        }
        memcpy(output, credentials[slot], credential_lengths[slot]);
        length = credential_lengths[slot];
        return WifiCredentialStorageStatus::Ok;
    }

    WifiCredentialStorageStatus writeWifiCredentialSlot(
        uint8_t slot, const uint8_t *input, size_t length) override {
        if (slot > 1 || input == nullptr ||
            length != kWifiCredentialEncodedBytes) {
            return WifiCredentialStorageStatus::IoFailure;
        }
        memcpy(credentials[slot], input, length);
        credential_lengths[slot] = length;
        return WifiCredentialStorageStatus::Ok;
    }

    WifiCredentialStorageStatus eraseWifiCredentialSlot(uint8_t slot) override {
        if (slot > 1) return WifiCredentialStorageStatus::IoFailure;
        if (credential_erase_failure != 0) {
            --credential_erase_failure;
            return WifiCredentialStorageStatus::IoFailure;
        }
        CryptoProvider::secureZero(credentials[slot], sizeof(credentials[slot]));
        credential_lengths[slot] = 0;
        return WifiCredentialStorageStatus::Ok;
    }

    WifiCredentialStorageStatus readWifiCredentialJournalSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        length = 0;
        if (slot > 1 || output == nullptr) {
            return WifiCredentialStorageStatus::IoFailure;
        }
        if (journal_lengths[slot] == 0) {
            return WifiCredentialStorageStatus::Empty;
        }
        if (capacity < journal_lengths[slot]) {
            return WifiCredentialStorageStatus::IoFailure;
        }
        memcpy(output, journals[slot], journal_lengths[slot]);
        length = journal_lengths[slot];
        return WifiCredentialStorageStatus::Ok;
    }

    WifiCredentialStorageStatus writeWifiCredentialJournalSlot(
        uint8_t slot, const uint8_t *input, size_t length) override {
        ++journal_write_count;
        if (journal_write_failure != 0 &&
            journal_write_count == journal_write_failure) {
            return WifiCredentialStorageStatus::IoFailure;
        }
        if (slot > 1 || input == nullptr ||
            length != kWifiCredentialJournalEncodedBytes) {
            return WifiCredentialStorageStatus::IoFailure;
        }
        memcpy(journals[slot], input, length);
        journal_lengths[slot] = length;
        return WifiCredentialStorageStatus::Ok;
    }

    WifiCredentialStorageStatus eraseWifiCredentialJournalSlot(
        uint8_t slot) override {
        if (slot > 1) return WifiCredentialStorageStatus::IoFailure;
        if (journal_erase_failure != 0) {
            --journal_erase_failure;
            return WifiCredentialStorageStatus::IoFailure;
        }
        CryptoProvider::secureZero(journals[slot], sizeof(journals[slot]));
        journal_lengths[slot] = 0;
        return WifiCredentialStorageStatus::Ok;
    }
};

WifiCredential credential(uint64_t generation, const char *ssid, const char *psk) {
    WifiCredential output = {};
    output.generation = generation;
    output.ssid_length = static_cast<uint8_t>(strlen(ssid));
    output.psk_length = static_cast<uint8_t>(strlen(psk));
    memcpy(output.ssid, ssid, output.ssid_length);
    memcpy(output.psk, psk, output.psk_length);
    return output;
}

bool credentialIs(
    const WifiCredential &value,
    uint64_t generation,
    const char *ssid
) {
    const size_t length = strlen(ssid);
    return value.generation == generation && value.ssid_length == length &&
        memcmp(value.ssid, ssid, length) == 0;
}

} // namespace

bool testWifiCredentialJournalPowerCuts() {
    WifiStore store;
    alignas(WifiCredentialJournalRecord)
        uint8_t workspace[kWifiCredentialWorkspaceBytes] = {};
    WifiCredentialJournalRecord journal = {};
    WifiCredential active = {};
    const WifiCredential original = credential(1, "trusted-net", "old-password");
    const WifiCredential replacement = credential(2, "new-net", "new-password");

    RL_CHECK(bootstrapWifiCredentialRuntime(
        store, store, original, workspace, sizeof(workspace), journal) ==
        WifiCredentialRuntimeStatus::Advanced);
    RL_CHECK(journal.phase == WifiCredentialPhase::ActiveOnly);
    RL_CHECK(reconcileWifiCredentialRuntime(
        store, store, workspace, sizeof(workspace), journal, active) ==
        WifiCredentialRuntimeStatus::Ready);
    RL_CHECK(credentialIs(active, 1, "trusted-net"));

    RL_CHECK(stageWifiCredentialCandidate(
        store, store, journal, replacement, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::Advanced);
    RL_CHECK(journal.phase == WifiCredentialPhase::CandidateStaged);
    CryptoProvider::secureZero(&active, sizeof(active));
    RL_CHECK(reconcileWifiCredentialRuntime(
        store, store, workspace, sizeof(workspace), journal, active) ==
        WifiCredentialRuntimeStatus::CandidatePending);
    RL_CHECK(credentialIs(active, 1, "trusted-net"));

    // Association/authentication/DHCP failure never promotes the candidate.
    RL_CHECK(abandonWifiCredentialCandidate(
        store, store, journal, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::Advanced);
    RL_CHECK(journal.phase == WifiCredentialPhase::ActiveOnly);
    RL_CHECK(store.credential_lengths[journal.active_slot] != 0);
    RL_CHECK(store.credential_lengths[journal.candidate_slot] == 0);

    RL_CHECK(stageWifiCredentialCandidate(
        store, store, journal, replacement, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::Advanced);
    RL_CHECK(markWifiCredentialCandidateValidated(
        store, journal, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::Advanced);

    // Power loss after the durable active switch but before old-secret erase
    // leaves the new network authoritative and cleanup retryable on boot.
    store.credential_erase_failure = 1;
    RL_CHECK(activateWifiCredentialCandidate(
        store, store, journal, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::CleanupPending);
    RL_CHECK(journal.phase == WifiCredentialPhase::ActiveSwitched);
    CryptoProvider::secureZero(&active, sizeof(active));
    RL_CHECK(reconcileWifiCredentialRuntime(
        store, store, workspace, sizeof(workspace), journal, active) ==
        WifiCredentialRuntimeStatus::Ready);
    RL_CHECK(credentialIs(active, 2, "new-net"));
    RL_CHECK(journal.phase == WifiCredentialPhase::ActiveOnly);
    RL_CHECK(store.credential_lengths[journal.candidate_slot] == 0);
    return true;
}

bool testWifiCredentialJournalMirrorRecoveryAndDivergence() {
    WifiStore store;
    alignas(WifiCredentialJournalRecord)
        uint8_t workspace[kWifiCredentialWorkspaceBytes] = {};
    WifiCredentialJournalRecord journal = {};
    WifiCredential active = {};
    const WifiCredential original = credential(1, "primary", "password-1");
    const WifiCredential replacement = credential(2, "candidate", "password-2");

    RL_CHECK(bootstrapWifiCredentialRuntime(
        store, store, original, workspace, sizeof(workspace), journal) ==
        WifiCredentialRuntimeStatus::Advanced);
    store.journal_write_count = 0;
    store.journal_write_failure = 2;
    RL_CHECK(stageWifiCredentialCandidate(
        store, store, journal, replacement, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::StorageFailure);

    // One successor mirror survived. Boot selects it, repairs the stale peer,
    // and still exposes only the old active credential until DHCP validation.
    store.journal_write_failure = 0;
    store.journal_write_count = 0;
    RL_CHECK(reconcileWifiCredentialRuntime(
        store, store, workspace, sizeof(workspace), journal, active) ==
        WifiCredentialRuntimeStatus::CandidatePending);
    RL_CHECK(credentialIs(active, 1, "primary"));
    WifiCredentialRecovery recovery = recoverWifiCredentialJournal(
        store, workspace, sizeof(workspace));
    RL_CHECK(recovery.status == WifiCredentialRecoveryStatus::Verified);

    // Two CRC-valid records at the same generation but with different
    // authority are not resolved by slot order.
    WifiCredentialJournalRecord divergent = recovery.record;
    divergent.phase = WifiCredentialPhase::CandidateValidated;
    size_t encoded = 0;
    RL_CHECK(encodeWifiCredentialJournal(
        divergent, workspace, sizeof(workspace), encoded) ==
        WifiCredentialStorageStatus::Ok);
    memcpy(store.journals[0], workspace, encoded);
    store.journal_lengths[0] = encoded;
    recovery = recoverWifiCredentialJournal(store, workspace, sizeof(workspace));
    RL_CHECK(recovery.status == WifiCredentialRecoveryStatus::Quarantined);
    return true;
}

bool testWifiCredentialSmallWorkSurvivesCodecPressure() {
    AtomicPersistentStore unavailable_codec;
    unavailable_codec.forceScratchAllocationFailureForTesting(true);
    RL_CHECK(!unavailable_codec.acquireScratchLease().valid());
    alignas(detail::WifiCredentialWork)
        uint8_t storage[sizeof(detail::WifiCredentialWork)];
    memset(storage, 0xA5, sizeof(storage));
    auto *work = new (storage) detail::WifiCredentialWork();
    WifiStore store;
    WifiCredentialJournalRecord journal = {};
    work->candidate = credential(1, "test-net", "test-password");
    RL_CHECK(sizeof(*work) <= 512);
    RL_CHECK(bootstrapWifiCredentialRuntime(
        store, store, work->candidate, work->journal, sizeof(work->journal), journal) ==
        WifiCredentialRuntimeStatus::Advanced);
    RL_CHECK(!unavailable_codec.scratchBackingAllocatedForTesting());
    work->~WifiCredentialWork();
    for (uint8_t byte : storage) RL_CHECK(byte == 0);
    return true;
}

bool testWifiCredentialResetCannotResurrectCredentials() {
    WifiStore store;
    alignas(WifiCredentialJournalRecord)
        uint8_t workspace[kWifiCredentialWorkspaceBytes] = {};
    WifiCredentialJournalRecord journal = {};
    WifiCredential active = {};
    const WifiCredential original = credential(1, "private-net", "secret");
    RL_CHECK(bootstrapWifiCredentialRuntime(
        store, store, original, workspace, sizeof(workspace), journal) ==
        WifiCredentialRuntimeStatus::Advanced);

    // A first erase failure still leaves the physical reset intent durable.
    // Another hold must resume that same intent, without a new generation.
    store.credential_erase_failure = 1;
    RL_CHECK(clearWifiCredentialRuntime(
        store, store, journal, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::CleanupPending);
    const uint64_t reset_generation = journal.record_generation;
    const unsigned reset_writes = store.journal_write_count;
    RL_CHECK(clearWifiCredentialRuntime(
        store, store, journal, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::Advanced);
    RL_CHECK(journal.record_generation == reset_generation);
    RL_CHECK(store.journal_write_count == reset_writes);
    RL_CHECK(journal.phase == WifiCredentialPhase::ResetPending);
    RL_CHECK(store.credential_lengths[0] == 0);
    RL_CHECK(store.credential_lengths[1] == 0);

    RL_CHECK(reconcileWifiCredentialRuntime(
        store, store, workspace, sizeof(workspace), journal, active) ==
        WifiCredentialRuntimeStatus::CleanupPending);
    RL_CHECK(store.journal_lengths[0] != 0);
    RL_CHECK(store.journal_lengths[1] != 0);

    // Cut during terminal journal deletion also remains retryable.
    store.journal_erase_failure = 1;
    RL_CHECK(finalizeWifiCredentialReset(store, store, journal) ==
        WifiCredentialRuntimeStatus::CleanupPending);
    RL_CHECK(clearWifiCredentialRuntime(
        store, store, journal, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::Advanced);
    RL_CHECK(store.journal_write_count == reset_writes);
    store.journal_erase_failure = 0;
    RL_CHECK(finalizeWifiCredentialReset(store, store, journal) ==
        WifiCredentialRuntimeStatus::Advanced);
    RL_CHECK(store.journal_lengths[0] == 0);
    RL_CHECK(store.journal_lengths[1] == 0);
    RL_CHECK(!wifiCredentialValid(active));
    RL_CHECK(clearWifiCredentialRuntime(
        store, store, journal, workspace, sizeof(workspace)) ==
        WifiCredentialRuntimeStatus::InvalidState);
    return true;
}
