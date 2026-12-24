#include "rangelink_production/trusted_time.h"

#include <string.h>

#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {
namespace {

bool addNoOverflow(uint64_t left, uint64_t right, uint64_t &output) {
    if (right > UINT64_MAX - left) return false;
    output = left + right;
    return true;
}

constexpr uint8_t kAnchorMagic[4] = {'R', 'T', 'A', '1'};

void put16(uint8_t *output, uint16_t value) {
    output[0] = static_cast<uint8_t>(value);
    output[1] = static_cast<uint8_t>(value >> 8U);
}

void put32(uint8_t *output, uint32_t value) {
    for (size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<uint8_t>(value >> (index * 8U));
    }
}

void put64(uint8_t *output, uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (index * 8U));
    }
}

uint16_t get16(const uint8_t *input) {
    return static_cast<uint16_t>(input[0]) |
        static_cast<uint16_t>(input[1]) << 8U;
}

uint32_t get32(const uint8_t *input) {
    uint32_t value = 0;
    for (size_t index = 0; index < 4; ++index) {
        value |= static_cast<uint32_t>(input[index]) << (index * 8U);
    }
    return value;
}

uint64_t get64(const uint8_t *input) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) {
        value |= static_cast<uint64_t>(input[index]) << (index * 8U);
    }
    return value;
}

bool encodeAnchorRecord(
    uint64_t journal_generation,
    const TrustedTimeAnchor &anchor,
    uint8_t output[kTrustedTimeAnchorRecordBytes]
) {
    if (journal_generation == 0 || !trustedTimeAnchorValid(anchor) ||
        output == nullptr) return false;
    memset(output, 0, kTrustedTimeAnchorRecordBytes);
    memcpy(output, kAnchorMagic, sizeof(kAnchorMagic));
    put16(output + 4, kTrustedTimeAnchorSchema);
    put64(output + 8, journal_generation);
    put16(output + 16, anchor.schema);
    put16(output + 18, anchor.reserved);
    put32(output + 20, anchor.authority_generation);
    put64(output + 24, anchor.assertion_serial);
    put64(output + 32, anchor.epoch_ms);
    put64(output + 40, anchor.uncertainty_ms);
    put32(output + 60, crc32(output, 60));
    return true;
}

bool decodeAnchorRecord(
    const uint8_t *input,
    size_t length,
    uint64_t &journal_generation,
    TrustedTimeAnchor &anchor
) {
    journal_generation = 0;
    memset(&anchor, 0, sizeof(anchor));
    if (input == nullptr || length != kTrustedTimeAnchorRecordBytes ||
        memcmp(input, kAnchorMagic, sizeof(kAnchorMagic)) != 0 ||
        get16(input + 4) != kTrustedTimeAnchorSchema ||
        input[6] != 0 || input[7] != 0 ||
        get32(input + 60) != crc32(input, 60)) return false;
    for (size_t index = 48; index < 60; ++index) {
        if (input[index] != 0) return false;
    }
    journal_generation = get64(input + 8);
    anchor.schema = get16(input + 16);
    anchor.reserved = get16(input + 18);
    anchor.authority_generation = get32(input + 20);
    anchor.assertion_serial = get64(input + 24);
    anchor.epoch_ms = get64(input + 32);
    anchor.uncertainty_ms = get64(input + 40);
    return journal_generation != 0 && trustedTimeAnchorValid(anchor);
}

bool equalAnchor(
    const TrustedTimeAnchor &left,
    const TrustedTimeAnchor &right
) {
    return left.schema == right.schema && left.reserved == right.reserved &&
        left.authority_generation == right.authority_generation &&
        left.assertion_serial == right.assertion_serial &&
        left.epoch_ms == right.epoch_ms &&
        left.uncertainty_ms == right.uncertainty_ms;
}

} // namespace

TrustedTimeAnchorJournal::TrustedTimeAnchorJournal()
    : anchor_{}, journal_generation_(0), active_slot_(0), loaded_(false),
      quarantined_(false) {}

TrustedTimeStatus TrustedTimeAnchorJournal::recover(
    TrustedTimeAnchorBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    memset(&anchor_, 0, sizeof(anchor_));
    journal_generation_ = 0;
    active_slot_ = 0;
    loaded_ = false;
    quarantined_ = false;
    if (workspace == nullptr ||
        workspace_capacity < kTrustedTimeAnchorJournalWorkspaceBytes) {
        return TrustedTimeStatus::InvalidArgument;
    }
    uint8_t *encoded[2] = {
        workspace, workspace + kTrustedTimeAnchorRecordBytes};
    size_t lengths[2] = {};
    bool empty[2] = {};
    bool valid[2] = {};
    uint64_t generations[2] = {};
    TrustedTimeAnchor anchors[2] = {};
    for (uint8_t slot = 0; slot < 2; ++slot) {
        const TrustedTimeAnchorStorageStatus read =
            store.readTrustedTimeAnchorSlot(
                slot, encoded[slot], kTrustedTimeAnchorRecordBytes,
                lengths[slot]);
        if (read == TrustedTimeAnchorStorageStatus::IoFailure) {
            memset(workspace, 0, kTrustedTimeAnchorJournalWorkspaceBytes);
            return TrustedTimeStatus::StorageFailure;
        }
        empty[slot] = read == TrustedTimeAnchorStorageStatus::Empty;
        valid[slot] = read == TrustedTimeAnchorStorageStatus::Ok &&
            decodeAnchorRecord(encoded[slot], lengths[slot],
                               generations[slot], anchors[slot]);
        if (!empty[slot] && !valid[slot]) {
            quarantined_ = true;
            memset(workspace, 0, kTrustedTimeAnchorJournalWorkspaceBytes);
            return TrustedTimeStatus::Quarantined;
        }
    }
    if (empty[0] && empty[1]) {
        memset(workspace, 0, kTrustedTimeAnchorJournalWorkspaceBytes);
        return TrustedTimeStatus::NoChange;
    }
    uint8_t selected = valid[1] &&
        (!valid[0] || generations[1] > generations[0]) ? 1U : 0U;
    if (valid[0] && valid[1] && generations[0] == generations[1] &&
        (!equalAnchor(anchors[0], anchors[1]) ||
         memcmp(encoded[0], encoded[1], kTrustedTimeAnchorRecordBytes) != 0)) {
        quarantined_ = true;
        memset(workspace, 0, kTrustedTimeAnchorJournalWorkspaceBytes);
        return TrustedTimeStatus::Quarantined;
    }
    const uint8_t other = static_cast<uint8_t>(selected ^ 1U);
    if (!valid[other]) {
        if (store.writeTrustedTimeAnchorSlot(
                other, encoded[selected], kTrustedTimeAnchorRecordBytes) !=
            TrustedTimeAnchorStorageStatus::Ok) {
            memset(workspace, 0, kTrustedTimeAnchorJournalWorkspaceBytes);
            return TrustedTimeStatus::StorageFailure;
        }
    }
    anchor_ = anchors[selected];
    journal_generation_ = generations[selected];
    active_slot_ = selected;
    loaded_ = true;
    memset(workspace, 0, kTrustedTimeAnchorJournalWorkspaceBytes);
    return TrustedTimeStatus::Accepted;
}

TrustedTimeStatus TrustedTimeAnchorJournal::persist(
    TrustedTimeAnchorBlobStore &store,
    const TrustedTimeAnchor &anchor,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (quarantined_ || workspace == nullptr ||
        workspace_capacity < kTrustedTimeAnchorJournalWorkspaceBytes ||
        !trustedTimeAnchorValid(anchor) || journal_generation_ == UINT64_MAX) {
        return quarantined_ ? TrustedTimeStatus::Quarantined
                            : TrustedTimeStatus::InvalidArgument;
    }
    if (loaded_ && equalAnchor(anchor_, anchor)) {
        return TrustedTimeStatus::NoChange;
    }
    const uint64_t next_generation = loaded_ ? journal_generation_ + 1U : 1U;
    const uint8_t target = loaded_ ? static_cast<uint8_t>(active_slot_ ^ 1U)
                                   : 0U;
    if (!encodeAnchorRecord(next_generation, anchor, workspace) ||
        store.writeTrustedTimeAnchorSlot(
            target, workspace, kTrustedTimeAnchorRecordBytes) !=
            TrustedTimeAnchorStorageStatus::Ok) {
        memset(workspace, 0, kTrustedTimeAnchorJournalWorkspaceBytes);
        return TrustedTimeStatus::StorageFailure;
    }
    size_t read_length = 0;
    const TrustedTimeAnchorStorageStatus read =
        store.readTrustedTimeAnchorSlot(
            target, workspace + kTrustedTimeAnchorRecordBytes,
            kTrustedTimeAnchorRecordBytes, read_length);
    uint64_t observed_generation = 0;
    TrustedTimeAnchor observed = {};
    const bool exact = read == TrustedTimeAnchorStorageStatus::Ok &&
        read_length == kTrustedTimeAnchorRecordBytes &&
        memcmp(workspace, workspace + kTrustedTimeAnchorRecordBytes,
               kTrustedTimeAnchorRecordBytes) == 0 &&
        decodeAnchorRecord(
            workspace + kTrustedTimeAnchorRecordBytes, read_length,
            observed_generation, observed) &&
        observed_generation == next_generation && equalAnchor(observed, anchor);
    memset(workspace, 0, kTrustedTimeAnchorJournalWorkspaceBytes);
    if (!exact) return TrustedTimeStatus::StorageFailure;
    anchor_ = anchor;
    journal_generation_ = next_generation;
    active_slot_ = target;
    loaded_ = true;
    return TrustedTimeStatus::Accepted;
}

bool TrustedTimeAnchorJournal::loaded() const { return loaded_; }
bool TrustedTimeAnchorJournal::quarantined() const { return quarantined_; }
bool TrustedTimeAnchorJournal::anchor(TrustedTimeAnchor &output) const {
    if (!loaded_ || quarantined_) return false;
    output = anchor_;
    return true;
}
uint64_t TrustedTimeAnchorJournal::journalGeneration() const {
    return journal_generation_;
}

bool trustedTimeAnchorValid(const TrustedTimeAnchor &anchor) {
    return anchor.schema == kTrustedTimeAnchorSchema && anchor.reserved == 0 &&
        anchor.authority_generation != 0 && anchor.assertion_serial != 0 &&
        anchor.epoch_ms >= kTrustedTimeMinimumEpochMs &&
        anchor.uncertainty_ms <= kTrustedTimeDefaultMaximumHoldoverMs;
}

bool authenticatedTimeAssertionValid(
    const AuthenticatedTimeAssertion &assertion
) {
    return assertion.authority_generation != 0 &&
        assertion.assertion_serial != 0 &&
        assertion.asserted_epoch_ms >= kTrustedTimeMinimumEpochMs &&
        assertion.valid_from_epoch_ms >= kTrustedTimeMinimumEpochMs &&
        assertion.valid_from_epoch_ms <= assertion.asserted_epoch_ms &&
        assertion.asserted_epoch_ms <= assertion.valid_until_epoch_ms &&
        assertion.uncertainty_ms <= kTrustedTimeDefaultMaximumHoldoverMs;
}

TrustedTimePolicy::TrustedTimePolicy(
    uint64_t rollback_tolerance_ms,
    uint64_t maximum_holdover_ms
) : state_(TrustedTimeState::Untrusted),
    durable_anchor_(),
    durable_anchor_present_(false),
    anchor_dirty_(false),
    base_epoch_ms_(0),
    base_monotonic_ms_(0),
    last_monotonic_ms_(0),
    rollback_tolerance_ms_(rollback_tolerance_ms),
    maximum_holdover_ms_(maximum_holdover_ms) {}

TrustedTimeStatus TrustedTimePolicy::begin(
    const TrustedTimeAnchor *durable_anchor,
    uint64_t monotonic_ms
) {
    memset(&durable_anchor_, 0, sizeof(durable_anchor_));
    durable_anchor_present_ = false;
    anchor_dirty_ = false;
    base_epoch_ms_ = 0;
    base_monotonic_ms_ = monotonic_ms;
    last_monotonic_ms_ = monotonic_ms;
    state_ = TrustedTimeState::Untrusted;
    if (rollback_tolerance_ms_ > kTrustedTimeDefaultMaximumHoldoverMs ||
        maximum_holdover_ms_ == 0) {
        return TrustedTimeStatus::InvalidArgument;
    }
    if (durable_anchor != nullptr) {
        if (!trustedTimeAnchorValid(*durable_anchor)) {
            state_ = TrustedTimeState::RollbackDetected;
            return TrustedTimeStatus::RollbackDetected;
        }
        durable_anchor_ = *durable_anchor;
        durable_anchor_present_ = true;
    }
    return TrustedTimeStatus::Accepted;
}

TrustedTimeStatus TrustedTimePolicy::beginSynchronization() {
    if (state_ == TrustedTimeState::RollbackDetected) {
        return TrustedTimeStatus::RollbackDetected;
    }
    if (state_ == TrustedTimeState::Trusted ||
        state_ == TrustedTimeState::Holdover) {
        return TrustedTimeStatus::NoChange;
    }
    state_ = TrustedTimeState::Synchronizing;
    return TrustedTimeStatus::Accepted;
}

TrustedTimeStatus TrustedTimePolicy::observeUnauthenticatedNetworkTime(
    uint64_t epoch_ms,
    uint64_t monotonic_ms
) {
    if (state_ == TrustedTimeState::RollbackDetected ||
        monotonic_ms < last_monotonic_ms_) {
        state_ = TrustedTimeState::RollbackDetected;
        return TrustedTimeStatus::RollbackDetected;
    }
    last_monotonic_ms_ = monotonic_ms;
    if (epoch_ms < kTrustedTimeMinimumEpochMs) {
        return TrustedTimeStatus::InvalidArgument;
    }
    if (durable_anchor_present_ &&
        (epoch_ms < durable_anchor_.epoch_ms) &&
        durable_anchor_.epoch_ms - epoch_ms > rollback_tolerance_ms_) {
        state_ = TrustedTimeState::RollbackDetected;
        return TrustedTimeStatus::RollbackDetected;
    }
    if (state_ == TrustedTimeState::Trusted ||
        state_ == TrustedTimeState::Holdover) {
        // An unauthenticated source cannot move a trusted clock in either
        // direction, even when it happens to be plausible.
        return TrustedTimeStatus::NoChange;
    }
    base_epoch_ms_ = epoch_ms;
    base_monotonic_ms_ = monotonic_ms;
    state_ = TrustedTimeState::ProvisionallyTrusted;
    return TrustedTimeStatus::Accepted;
}

TrustedTimeStatus TrustedTimePolicy::acceptAuthenticatedAssertion(
    const AuthenticatedTimeAssertion &assertion,
    bool authentication_verified,
    uint32_t expected_authority_generation,
    uint64_t monotonic_ms
) {
    if (state_ == TrustedTimeState::RollbackDetected ||
        monotonic_ms < last_monotonic_ms_) {
        state_ = TrustedTimeState::RollbackDetected;
        return TrustedTimeStatus::RollbackDetected;
    }
    last_monotonic_ms_ = monotonic_ms;
    if (!authentication_verified) {
        return TrustedTimeStatus::AuthenticationFailure;
    }
    if (!authenticatedTimeAssertionValid(assertion) ||
        expected_authority_generation == 0 ||
        assertion.authority_generation != expected_authority_generation) {
        return TrustedTimeStatus::InvalidArgument;
    }
    if (durable_anchor_present_ &&
        assertion.authority_generation <
            durable_anchor_.authority_generation) {
        return TrustedTimeStatus::StaleAssertion;
    }
    if (durable_anchor_present_ &&
        assertion.authority_generation ==
            durable_anchor_.authority_generation &&
        assertion.assertion_serial <= durable_anchor_.assertion_serial) {
        return TrustedTimeStatus::StaleAssertion;
    }
    if (durable_anchor_present_ &&
        assertion.asserted_epoch_ms < durable_anchor_.epoch_ms) {
        state_ = TrustedTimeState::RollbackDetected;
        return TrustedTimeStatus::RollbackDetected;
    }
    base_epoch_ms_ = assertion.asserted_epoch_ms;
    base_monotonic_ms_ = monotonic_ms;
    durable_anchor_.schema = kTrustedTimeAnchorSchema;
    durable_anchor_.reserved = 0;
    durable_anchor_.authority_generation = assertion.authority_generation;
    durable_anchor_.assertion_serial = assertion.assertion_serial;
    durable_anchor_.epoch_ms = assertion.asserted_epoch_ms;
    durable_anchor_.uncertainty_ms = assertion.uncertainty_ms;
    durable_anchor_present_ = true;
    anchor_dirty_ = true;
    state_ = TrustedTimeState::Trusted;
    return TrustedTimeStatus::Accepted;
}

TrustedTimeStatus TrustedTimePolicy::enterHoldover(uint64_t monotonic_ms) {
    if (monotonic_ms < last_monotonic_ms_) {
        state_ = TrustedTimeState::RollbackDetected;
        return TrustedTimeStatus::RollbackDetected;
    }
    last_monotonic_ms_ = monotonic_ms;
    if (state_ != TrustedTimeState::Trusted) {
        return TrustedTimeStatus::NoChange;
    }
    state_ = TrustedTimeState::Holdover;
    return TrustedTimeStatus::Accepted;
}

TrustedTimeStatus TrustedTimePolicy::sample(
    uint64_t monotonic_ms,
    uint64_t &epoch_ms
) {
    epoch_ms = 0;
    if (state_ == TrustedTimeState::RollbackDetected ||
        monotonic_ms < last_monotonic_ms_ ||
        monotonic_ms < base_monotonic_ms_) {
        state_ = TrustedTimeState::RollbackDetected;
        return TrustedTimeStatus::RollbackDetected;
    }
    last_monotonic_ms_ = monotonic_ms;
    if (state_ != TrustedTimeState::Trusted &&
        state_ != TrustedTimeState::Holdover) {
        return TrustedTimeStatus::NoChange;
    }
    const uint64_t elapsed = monotonic_ms - base_monotonic_ms_;
    if (elapsed > maximum_holdover_ms_) {
        state_ = TrustedTimeState::Untrusted;
        return TrustedTimeStatus::HoldoverExpired;
    }
    if (!addNoOverflow(base_epoch_ms_, elapsed, epoch_ms)) {
        state_ = TrustedTimeState::RollbackDetected;
        return TrustedTimeStatus::RollbackDetected;
    }
    return TrustedTimeStatus::Accepted;
}

TrustedTimeState TrustedTimePolicy::state() const { return state_; }

bool TrustedTimePolicy::credentialActivationAllowed() const {
    return state_ == TrustedTimeState::Trusted;
}

bool TrustedTimePolicy::durableAnchorCandidate(TrustedTimeAnchor &anchor) const {
    if (!durable_anchor_present_ || !anchor_dirty_ ||
        !trustedTimeAnchorValid(durable_anchor_)) return false;
    anchor = durable_anchor_;
    return true;
}

} // namespace production
} // namespace rangelink
