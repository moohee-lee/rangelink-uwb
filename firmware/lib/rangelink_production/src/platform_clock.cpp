#include "rangelink_production/platform_clock.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include <esp_timer.h>
#include <time.h>
#include <sys/time.h>

namespace rangelink {
namespace production {
namespace {

constexpr uint64_t kMinimumTrustedEpochMs = UINT64_C(1704067200000); // 2024-01-01 UTC

} // namespace

ProductionEpochClock::ProductionEpochClock()
    : store_(nullptr), journal_(), policy_(), initialized_(false),
      synchronization_started_(false), synchronized_(false),
      last_epoch_ms_(0) {}

bool ProductionEpochClock::begin(TrustedTimeAnchorBlobStore &store) {
    uint8_t workspace[kTrustedTimeAnchorJournalWorkspaceBytes] = {};
    const TrustedTimeStatus recovered = journal_.recover(
        store, workspace, sizeof(workspace));
    if (recovered != TrustedTimeStatus::Accepted &&
        recovered != TrustedTimeStatus::NoChange) return false;
    TrustedTimeAnchor anchor = {};
    const bool present = journal_.anchor(anchor);
    const TrustedTimeStatus begun = policy_.begin(
        present ? &anchor : nullptr, monotonicNowMs());
    memset(&anchor, 0, sizeof(anchor));
    if (begun != TrustedTimeStatus::Accepted) return false;
    store_ = &store;
    initialized_ = true;
    synchronization_started_ = false;
    synchronized_ = false;
    last_epoch_ms_ = 0;
    return true;
}

void ProductionEpochClock::beginNetworkSynchronization() {
    if (!initialized_ || synchronization_started_) return;
    synchronization_started_ = true;
    (void)policy_.beginSynchronization();
    // This only configures SNTP; it does not block waiting for the network.
    configTime(0, 0, "pool.ntp.org");
}

uint64_t ProductionEpochClock::nowEpochMs(uint64_t *sampled_monotonic_ms) {
    const uint64_t monotonic_ms = monotonicNowMs();
    if (sampled_monotonic_ms != nullptr) *sampled_monotonic_ms = monotonic_ms;
    if (!initialized_) return 0;
    uint64_t trusted_epoch_ms = 0;
    if (policy_.sample(monotonic_ms, trusted_epoch_ms) ==
            TrustedTimeStatus::Accepted &&
        trusted_epoch_ms >= last_epoch_ms_) {
        last_epoch_ms_ = trusted_epoch_ms;
        synchronized_ = true;
        return trusted_epoch_ms;
    }
    if (policy_.state() == TrustedTimeState::RollbackDetected) {
        synchronized_ = false;
        return 0;
    }
    timeval current = {};
    if (gettimeofday(&current, nullptr) != 0 || current.tv_sec < 0 ||
        current.tv_usec < 0 || current.tv_usec >= 1000000) {
        synchronized_ = false;
        return 0;
    }
    const uint64_t seconds = static_cast<uint64_t>(current.tv_sec);
    if (seconds > UINT64_MAX / 1000U) {
        synchronized_ = false;
        return 0;
    }
    const uint64_t epoch_ms = seconds * 1000U +
        static_cast<uint64_t>(current.tv_usec / 1000);
    if (epoch_ms < kMinimumTrustedEpochMs ||
        (last_epoch_ms_ != 0 && epoch_ms < last_epoch_ms_)) {
        synchronized_ = false;
        return 0;
    }
    const TrustedTimeStatus observed =
        policy_.observeUnauthenticatedNetworkTime(epoch_ms, monotonic_ms);
    if (observed != TrustedTimeStatus::Accepted &&
        observed != TrustedTimeStatus::NoChange) {
        synchronized_ = false;
        return 0;
    }
#if defined(RANGELINK_INTEGRATION)
    // A fresh integration kit has no HSM-backed controller from which to obtain
    // the first authenticated time assertion. Permit SNTP only in the visibly
    // marked, non-production build so initial physical Edge pairing can be
    // exercised. Production continues to return zero below.
    last_epoch_ms_ = epoch_ms;
    synchronized_ = true;
    return epoch_ms;
#endif
    // SNTP is an availability hint only.  Exposing it as an operational epoch
    // would let an unauthenticated network source open registration, ranging,
    // or expiry-sensitive maintenance before a controller proof establishes a
    // durable rollback anchor.  A verified Hello may still consume the
    // provisional observation and promote the clock through
    // acceptAuthenticatedControllerTime().
    synchronized_ = false;
    return 0;
}

bool ProductionEpochClock::synchronized() const { return synchronized_; }

bool ProductionEpochClock::acceptAuthenticatedControllerTime(
    uint64_t asserted_epoch_ms,
    uint64_t valid_until_epoch_ms,
    uint32_t authority_generation,
    uint64_t assertion_serial,
    uint64_t monotonic_ms
) {
    if (!initialized_ || store_ == nullptr || asserted_epoch_ms == 0 ||
        valid_until_epoch_ms < asserted_epoch_ms ||
        authority_generation == 0 || assertion_serial == 0) return false;
    AuthenticatedTimeAssertion assertion = {};
    assertion.authority_generation = authority_generation;
    assertion.assertion_serial = assertion_serial;
    assertion.asserted_epoch_ms = asserted_epoch_ms;
    assertion.valid_from_epoch_ms = asserted_epoch_ms;
    assertion.valid_until_epoch_ms = valid_until_epoch_ms;
    assertion.uncertainty_ms = 1000;

    // Mutate a copy first: a verified assertion becomes activation authority
    // only after its rollback anchor is durably committed and read back.
    TrustedTimePolicy candidate = policy_;
    const TrustedTimeStatus accepted = candidate.acceptAuthenticatedAssertion(
        assertion, true, authority_generation, monotonic_ms);
    memset(&assertion, 0, sizeof(assertion));
    if (accepted == TrustedTimeStatus::StaleAssertion) {
        return policy_.credentialActivationAllowed();
    }
    if (accepted != TrustedTimeStatus::Accepted) return false;
    TrustedTimeAnchor anchor = {};
    if (!candidate.durableAnchorCandidate(anchor)) return false;
    uint8_t workspace[kTrustedTimeAnchorJournalWorkspaceBytes] = {};
    const TrustedTimeStatus persisted = journal_.persist(
        *store_, anchor, workspace, sizeof(workspace));
    memset(&anchor, 0, sizeof(anchor));
    if (persisted != TrustedTimeStatus::Accepted &&
        persisted != TrustedTimeStatus::NoChange) return false;
    policy_ = candidate;
    last_epoch_ms_ = asserted_epoch_ms;
    synchronized_ = true;
    return true;
}

bool ProductionEpochClock::credentialActivationAllowed() const {
    return initialized_ && policy_.credentialActivationAllowed();
}

TrustedTimeState ProductionEpochClock::trustState() const {
    return policy_.state();
}

uint64_t ProductionEpochClock::monotonicNowMs() const {
    const int64_t micros = esp_timer_get_time();
    return micros <= 0 ? 0 : static_cast<uint64_t>(micros) / 1000U;
}

MonotonicMillis64::MonotonicMillis64()
    : last_millis32_(0), wrap_base_(0), sampled_(false) {}

uint64_t MonotonicMillis64::sample(uint32_t millis32) {
    if (sampled_ && millis32 < last_millis32_) {
        wrap_base_ += UINT64_C(1) << 32U;
    }
    last_millis32_ = millis32;
    sampled_ = true;
    return wrap_base_ + millis32;
}

} // namespace production
} // namespace rangelink

#endif
