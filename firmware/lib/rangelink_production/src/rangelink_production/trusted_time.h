#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

enum class TrustedTimeState : uint8_t {
    Untrusted = 0,
    Synchronizing,
    ProvisionallyTrusted,
    Trusted,
    Holdover,
    RollbackDetected,
};

enum class TrustedTimeStatus : uint8_t {
    Accepted = 0,
    NoChange,
    InvalidArgument,
    AuthenticationFailure,
    StaleAssertion,
    RollbackDetected,
    HoldoverExpired,
    StorageFailure,
    Quarantined,
};

enum class TrustedTimeAnchorStorageStatus : uint8_t {
    Ok = 0,
    Empty,
    IoFailure,
};

class TrustedTimeAnchorBlobStore {
public:
    virtual ~TrustedTimeAnchorBlobStore() {}
    virtual TrustedTimeAnchorStorageStatus readTrustedTimeAnchorSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length) = 0;
    virtual TrustedTimeAnchorStorageStatus writeTrustedTimeAnchorSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length) = 0;
};

struct TrustedTimeAnchor {
    uint16_t schema;
    uint16_t reserved;
    uint32_t authority_generation;
    uint64_t assertion_serial;
    uint64_t epoch_ms;
    uint64_t uncertainty_ms;
};

struct AuthenticatedTimeAssertion {
    uint32_t authority_generation;
    uint64_t assertion_serial;
    uint64_t asserted_epoch_ms;
    uint64_t valid_from_epoch_ms;
    uint64_t valid_until_epoch_ms;
    uint64_t uncertainty_ms;
};

constexpr uint16_t kTrustedTimeAnchorSchema = 1;
constexpr uint64_t kTrustedTimeMinimumEpochMs = UINT64_C(1704067200000);
constexpr uint64_t kTrustedTimeDefaultRollbackToleranceMs = UINT64_C(300000);
constexpr uint64_t kTrustedTimeDefaultMaximumHoldoverMs = UINT64_C(86400000);
constexpr size_t kTrustedTimeAnchorRecordBytes = 64;
constexpr size_t kTrustedTimeAnchorJournalWorkspaceBytes =
    kTrustedTimeAnchorRecordBytes * 2U;

bool trustedTimeAnchorValid(const TrustedTimeAnchor &anchor);
bool authenticatedTimeAssertionValid(
    const AuthenticatedTimeAssertion &assertion);

// Power-cut-safe A/B owner for the rollback anchor. A corrupt or divergent
// same-generation pair is quarantined; it is never treated as an empty store.
class TrustedTimeAnchorJournal final {
public:
    TrustedTimeAnchorJournal();

    TrustedTimeStatus recover(
        TrustedTimeAnchorBlobStore &store,
        uint8_t *workspace,
        size_t workspace_capacity);
    TrustedTimeStatus persist(
        TrustedTimeAnchorBlobStore &store,
        const TrustedTimeAnchor &anchor,
        uint8_t *workspace,
        size_t workspace_capacity);

    bool loaded() const;
    bool quarantined() const;
    bool anchor(TrustedTimeAnchor &output) const;
    uint64_t journalGeneration() const;

private:
    TrustedTimeAnchor anchor_;
    uint64_t journal_generation_;
    uint8_t active_slot_;
    bool loaded_;
    bool quarantined_;
};

// Pure time-trust policy. Signature/secure-channel verification is performed
// by the caller, but this owner requires an explicit verified bit and pins the
// assertion to the configured authority generation. DHCP and SNTP observations
// can improve availability only; they can never authorize credential changes.
class TrustedTimePolicy final {
public:
    explicit TrustedTimePolicy(
        uint64_t rollback_tolerance_ms =
            kTrustedTimeDefaultRollbackToleranceMs,
        uint64_t maximum_holdover_ms =
            kTrustedTimeDefaultMaximumHoldoverMs);

    TrustedTimeStatus begin(
        const TrustedTimeAnchor *durable_anchor,
        uint64_t monotonic_ms);
    TrustedTimeStatus beginSynchronization();
    TrustedTimeStatus observeUnauthenticatedNetworkTime(
        uint64_t epoch_ms,
        uint64_t monotonic_ms);
    TrustedTimeStatus acceptAuthenticatedAssertion(
        const AuthenticatedTimeAssertion &assertion,
        bool authentication_verified,
        uint32_t expected_authority_generation,
        uint64_t monotonic_ms);
    TrustedTimeStatus enterHoldover(uint64_t monotonic_ms);
    TrustedTimeStatus sample(uint64_t monotonic_ms, uint64_t &epoch_ms);

    TrustedTimeState state() const;
    bool credentialActivationAllowed() const;
    bool durableAnchorCandidate(TrustedTimeAnchor &anchor) const;

private:
    TrustedTimeState state_;
    TrustedTimeAnchor durable_anchor_;
    bool durable_anchor_present_;
    bool anchor_dirty_;
    uint64_t base_epoch_ms_;
    uint64_t base_monotonic_ms_;
    uint64_t last_monotonic_ms_;
    uint64_t rollback_tolerance_ms_;
    uint64_t maximum_holdover_ms_;
};

} // namespace production
} // namespace rangelink
