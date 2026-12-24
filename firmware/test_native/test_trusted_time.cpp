#include "test_support.h"

#include "rangelink_production/trusted_time.h"

using namespace rangelink::production;

namespace {

class MemoryTimeStore final : public TrustedTimeAnchorBlobStore {
public:
    uint8_t slots[2][kTrustedTimeAnchorRecordBytes] = {};
    size_t lengths[2] = {};
    int fail_write_slot = -1;

    TrustedTimeAnchorStorageStatus readTrustedTimeAnchorSlot(
        uint8_t slot, uint8_t *output, size_t capacity,
        size_t &length) override {
        length = 0;
        if (slot > 1 || output == nullptr ||
            capacity < lengths[slot]) {
            return TrustedTimeAnchorStorageStatus::IoFailure;
        }
        if (lengths[slot] == 0) {
            return TrustedTimeAnchorStorageStatus::Empty;
        }
        memcpy(output, slots[slot], lengths[slot]);
        length = lengths[slot];
        return TrustedTimeAnchorStorageStatus::Ok;
    }

    TrustedTimeAnchorStorageStatus writeTrustedTimeAnchorSlot(
        uint8_t slot, const uint8_t *input, size_t length) override {
        if (slot > 1 || input == nullptr ||
            length != kTrustedTimeAnchorRecordBytes ||
            fail_write_slot == static_cast<int>(slot)) {
            return TrustedTimeAnchorStorageStatus::IoFailure;
        }
        memcpy(slots[slot], input, length);
        lengths[slot] = length;
        return TrustedTimeAnchorStorageStatus::Ok;
    }
};

TrustedTimeAnchor anchorValue(
    uint32_t authority,
    uint64_t serial,
    uint64_t epoch
) {
    TrustedTimeAnchor value = {};
    value.schema = kTrustedTimeAnchorSchema;
    value.authority_generation = authority;
    value.assertion_serial = serial;
    value.epoch_ms = epoch;
    value.uncertainty_ms = 100;
    return value;
}

AuthenticatedTimeAssertion assertion(
    uint64_t serial,
    uint64_t epoch,
    uint32_t authority = 7
) {
    AuthenticatedTimeAssertion value = {};
    value.authority_generation = authority;
    value.assertion_serial = serial;
    value.asserted_epoch_ms = epoch;
    value.valid_from_epoch_ms = epoch - 1000;
    value.valid_until_epoch_ms = epoch + 60000;
    value.uncertainty_ms = 250;
    return value;
}

} // namespace

bool testTrustedTimeRequiresAuthenticatedAssertion() {
    TrustedTimePolicy policy;
    RL_CHECK(policy.begin(nullptr, 100) == TrustedTimeStatus::Accepted);
    RL_CHECK(policy.beginSynchronization() == TrustedTimeStatus::Accepted);
    RL_CHECK(policy.observeUnauthenticatedNetworkTime(
        1750000000000ULL, 200) == TrustedTimeStatus::Accepted);
    RL_CHECK(policy.state() == TrustedTimeState::ProvisionallyTrusted);
    RL_CHECK(!policy.credentialActivationAllowed());

    RL_CHECK(policy.acceptAuthenticatedAssertion(
        assertion(1, 1750000001000ULL), false, 7, 300) ==
        TrustedTimeStatus::AuthenticationFailure);
    RL_CHECK(!policy.credentialActivationAllowed());
    RL_CHECK(policy.acceptAuthenticatedAssertion(
        assertion(1, 1750000001000ULL), true, 8, 300) ==
        TrustedTimeStatus::InvalidArgument);
    RL_CHECK(policy.acceptAuthenticatedAssertion(
        assertion(1, 1750000001000ULL), true, 7, 300) ==
        TrustedTimeStatus::Accepted);
    RL_CHECK(policy.state() == TrustedTimeState::Trusted);
    RL_CHECK(policy.credentialActivationAllowed());
    TrustedTimeAnchor anchor = {};
    RL_CHECK(policy.durableAnchorCandidate(anchor));
    RL_CHECK(anchor.assertion_serial == 1);

    uint64_t epoch = 0;
    RL_CHECK(policy.sample(1300, epoch) == TrustedTimeStatus::Accepted);
    RL_CHECK(epoch == 1750000002000ULL);
    RL_CHECK(policy.enterHoldover(1300) == TrustedTimeStatus::Accepted);
    RL_CHECK(!policy.credentialActivationAllowed());
    RL_CHECK(policy.sample(2300, epoch) == TrustedTimeStatus::Accepted);
    RL_CHECK(epoch == 1750000003000ULL);
    return true;
}

bool testTrustedTimeRollbackAndHoldoverExpiry() {
    TrustedTimeAnchor anchor = {};
    anchor.schema = kTrustedTimeAnchorSchema;
    anchor.authority_generation = 4;
    anchor.assertion_serial = 9;
    anchor.epoch_ms = 1750000000000ULL;
    anchor.uncertainty_ms = 100;

    TrustedTimePolicy rollback_policy;
    RL_CHECK(rollback_policy.begin(&anchor, 0) == TrustedTimeStatus::Accepted);
    RL_CHECK(rollback_policy.beginSynchronization() == TrustedTimeStatus::Accepted);
    RL_CHECK(rollback_policy.observeUnauthenticatedNetworkTime(
        anchor.epoch_ms - kTrustedTimeDefaultRollbackToleranceMs - 1, 10) ==
        TrustedTimeStatus::RollbackDetected);
    RL_CHECK(rollback_policy.state() == TrustedTimeState::RollbackDetected);
    RL_CHECK(rollback_policy.acceptAuthenticatedAssertion(
        assertion(10, anchor.epoch_ms + 1000, 4), true, 4, 20) ==
        TrustedTimeStatus::RollbackDetected);

    TrustedTimePolicy holdover_policy(1000, 5000);
    RL_CHECK(holdover_policy.begin(nullptr, 100) == TrustedTimeStatus::Accepted);
    RL_CHECK(holdover_policy.acceptAuthenticatedAssertion(
        assertion(1, 1750000100000ULL, 4), true, 4, 200) ==
        TrustedTimeStatus::Accepted);
    RL_CHECK(holdover_policy.enterHoldover(300) == TrustedTimeStatus::Accepted);
    uint64_t epoch = 0;
    RL_CHECK(holdover_policy.sample(5200, epoch) == TrustedTimeStatus::Accepted);
    RL_CHECK(holdover_policy.sample(5201, epoch) ==
        TrustedTimeStatus::HoldoverExpired);
    RL_CHECK(holdover_policy.state() == TrustedTimeState::Untrusted);

    TrustedTimePolicy rotated_authority;
    RL_CHECK(rotated_authority.begin(&anchor, 0) ==
        TrustedTimeStatus::Accepted);
    RL_CHECK(rotated_authority.acceptAuthenticatedAssertion(
        assertion(1, anchor.epoch_ms + 5000, 5), true, 5, 10) ==
        TrustedTimeStatus::Accepted);
    return true;
}

bool testTrustedTimeAnchorJournalPowerCutsAndDivergence() {
    uint8_t workspace[kTrustedTimeAnchorJournalWorkspaceBytes] = {};
    MemoryTimeStore store;
    TrustedTimeAnchorJournal journal;
    RL_CHECK(journal.recover(store, workspace, sizeof(workspace)) ==
        TrustedTimeStatus::NoChange);
    const TrustedTimeAnchor first = anchorValue(3, 9, 1750000000000ULL);
    RL_CHECK(journal.persist(store, first, workspace, sizeof(workspace)) ==
        TrustedTimeStatus::Accepted);

    TrustedTimeAnchorJournal recovered;
    RL_CHECK(recovered.recover(store, workspace, sizeof(workspace)) ==
        TrustedTimeStatus::Accepted);
    RL_CHECK(store.lengths[0] == kTrustedTimeAnchorRecordBytes);
    RL_CHECK(store.lengths[1] == kTrustedTimeAnchorRecordBytes);
    TrustedTimeAnchor observed = {};
    RL_CHECK(recovered.anchor(observed));
    RL_CHECK(observed.assertion_serial == 9);

    const TrustedTimeAnchor second = anchorValue(3, 10, 1750000005000ULL);
    store.fail_write_slot = 1;
    RL_CHECK(recovered.persist(store, second, workspace, sizeof(workspace)) ==
        TrustedTimeStatus::StorageFailure);
    store.fail_write_slot = -1;
    TrustedTimeAnchorJournal after_cut;
    RL_CHECK(after_cut.recover(store, workspace, sizeof(workspace)) ==
        TrustedTimeStatus::Accepted);
    RL_CHECK(after_cut.anchor(observed));
    RL_CHECK(observed.assertion_serial == 9);

    MemoryTimeStore alternate;
    TrustedTimeAnchorJournal alternate_journal;
    RL_CHECK(alternate_journal.recover(
        alternate, workspace, sizeof(workspace)) ==
        TrustedTimeStatus::NoChange);
    RL_CHECK(alternate_journal.persist(
        alternate, second, workspace, sizeof(workspace)) ==
        TrustedTimeStatus::Accepted);
    memcpy(store.slots[1], alternate.slots[0], kTrustedTimeAnchorRecordBytes);
    store.lengths[1] = kTrustedTimeAnchorRecordBytes;
    TrustedTimeAnchorJournal divergent;
    RL_CHECK(divergent.recover(store, workspace, sizeof(workspace)) ==
        TrustedTimeStatus::Quarantined);
    RL_CHECK(divergent.quarantined());
    RL_CHECK(!divergent.anchor(observed));
    return true;
}
