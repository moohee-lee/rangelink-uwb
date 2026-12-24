#include "test_support.h"

#include <limits.h>

using namespace rangelink::core;
using namespace test_support;

namespace {

PresenceConfig testConfig() {
    PresenceConfig config = PresenceConfig::defaults();
    config.entry_threshold_mm = 1000;
    config.exit_threshold_mm = 1300;
    config.quality_floor = 10;
    config.stale_timeout_ms = 100;
    config.cooldown_ms = 50;
    return config;
}

PresenceUpdate sample(
    PresenceEvaluator &evaluator,
    int32_t distance_mm,
    int16_t quality,
    uint64_t time_ms,
    bool valid = true
) {
    const DistanceSample value = {distance_mm, quality, valid, time_ms};
    return evaluator.addSample(value);
}

void feedEntry(PresenceEvaluator &evaluator, uint64_t start_ms) {
    sample(evaluator, 900, 20, start_ms);
    sample(evaluator, 800, 20, start_ms + 1U);
    sample(evaluator, 700, 20, start_ms + 2U);
}

} // namespace

bool testPresenceEntryEvidenceAndQuality() {
    PresenceEvaluator evaluator(testConfig());
    RL_CHECK_EQ(
        evaluator.setSecurityContext(true, false, 0).event,
        PresenceEvent::None
    );

    PresenceUpdate update = sample(evaluator, 900, 20, 1);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    update = sample(evaluator, 800, 20, 2);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    update = sample(evaluator, 700, 20, 3);
    RL_CHECK_EQ(update.event, PresenceEvent::BecamePresent);
    RL_CHECK_EQ(update.reason, PresenceReason::EntryEvidence);
    RL_CHECK_EQ(update.state, PresenceState::Present);
    RL_CHECK_EQ(update.filtered_distance_mm, 800U);

    PresenceEvaluator low_quality(testConfig());
    low_quality.setSecurityContext(true, false, 0);
    RL_CHECK(!sample(low_quality, 900, 9, 1).sample_accepted);
    RL_CHECK(!sample(low_quality, 800, 9, 2).sample_accepted);
    RL_CHECK(!sample(low_quality, 700, 9, 3).sample_accepted);
    RL_CHECK_EQ(low_quality.state(), PresenceState::NotPresent);
    feedEntry(low_quality, 4);
    RL_CHECK_EQ(low_quality.state(), PresenceState::Present);

    PresenceEvaluator non_decreasing(testConfig());
    non_decreasing.setSecurityContext(true, false, 0);
    sample(non_decreasing, 800, 20, 1);
    sample(non_decreasing, 850, 20, 2);
    sample(non_decreasing, 700, 20, 3);
    RL_CHECK_EQ(non_decreasing.state(), PresenceState::NotPresent);
    sample(non_decreasing, 600, 20, 4);
    RL_CHECK_EQ(non_decreasing.state(), PresenceState::Present);
    return true;
}

bool testPresenceMedianHysteresisAndTransitionOnly() {
    PresenceEvaluator evaluator(testConfig());
    evaluator.setSecurityContext(true, false, 0);

    sample(evaluator, 5000, 20, 1);
    sample(evaluator, 900, 20, 2);
    sample(evaluator, 800, 20, 3);
    PresenceUpdate update = sample(evaluator, 700, 20, 4);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    update = sample(evaluator, 600, 20, 5);
    RL_CHECK_EQ(update.event, PresenceEvent::BecamePresent);
    RL_CHECK_EQ(update.filtered_distance_mm, 800U);

    update = sample(evaluator, 1100, 20, 6);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    RL_CHECK_EQ(update.state, PresenceState::Present);
    update = sample(evaluator, 1200, 20, 7);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    RL_CHECK_EQ(update.state, PresenceState::Present);

    // The five-sample median and three-sample exit evidence reject one spike.
    update = sample(evaluator, 5000, 20, 8);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    sample(evaluator, 1600, 20, 9);
    sample(evaluator, 1700, 20, 10);
    sample(evaluator, 1800, 20, 11);
    update = sample(evaluator, 1900, 20, 12);
    RL_CHECK_EQ(update.event, PresenceEvent::BecameNotPresent);
    RL_CHECK_EQ(update.reason, PresenceReason::ExitHysteresis);

    update = sample(evaluator, 2000, 20, 13);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    RL_CHECK_EQ(update.state, PresenceState::NotPresent);
    return true;
}

bool testPresenceStaleCooldownAndClockOrder() {
    PresenceEvaluator evaluator(testConfig());
    evaluator.setSecurityContext(true, false, 0);
    feedEntry(evaluator, 1);
    RL_CHECK_EQ(evaluator.state(), PresenceState::Present);

    PresenceUpdate update = evaluator.tick(102);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    update = evaluator.tick(103);
    RL_CHECK_EQ(update.event, PresenceEvent::BecameNotPresent);
    RL_CHECK_EQ(update.reason, PresenceReason::Stale);
    RL_CHECK_EQ(evaluator.tick(104).event, PresenceEvent::None);

    // Evidence may accumulate during cooldown but cannot enter before t=153.
    sample(evaluator, 900, 20, 120);
    sample(evaluator, 800, 20, 121);
    update = sample(evaluator, 700, 20, 122);
    RL_CHECK_EQ(update.event, PresenceEvent::None);
    RL_CHECK_EQ(evaluator.state(), PresenceState::NotPresent);
    update = sample(evaluator, 600, 20, 153);
    RL_CHECK_EQ(update.event, PresenceEvent::BecamePresent);

    const int32_t before = evaluator.filteredDistanceMm();
    update = sample(evaluator, 1, 99, 152); // out of order
    RL_CHECK(!update.sample_accepted);
    RL_CHECK_EQ(evaluator.filteredDistanceMm(), before);

    PresenceConfig overflow_config = testConfig();
    overflow_config.cooldown_ms = 100;
    PresenceEvaluator overflow(overflow_config);
    overflow.setSecurityContext(true, false, UINT64_MAX - 20U);
    // No arithmetic wrap is observable when a present state loses authorization.
    sample(overflow, 900, 20, UINT64_MAX - 19U);
    sample(overflow, 800, 20, UINT64_MAX - 18U);
    sample(overflow, 700, 20, UINT64_MAX - 17U);
    RL_CHECK_EQ(overflow.state(), PresenceState::Present);
    RL_CHECK_EQ(
        overflow.setSecurityContext(false, false, UINT64_MAX - 16U).event,
        PresenceEvent::BecameNotPresent
    );
    return true;
}

bool testPresenceSecurityGates() {
    PresenceEvaluator evaluator(testConfig());
    feedEntry(evaluator, 1);
    RL_CHECK_EQ(evaluator.state(), PresenceState::NotPresent);

    // Ignored unauthenticated data cannot poison the trusted monotonic clock.
    RL_CHECK(!sample(evaluator, 1, 99, UINT64_MAX).sample_accepted);

    evaluator.setSecurityContext(true, true, 10);
    feedEntry(evaluator, 11);
    RL_CHECK_EQ(evaluator.state(), PresenceState::NotPresent);

    evaluator.setSecurityContext(true, false, 20);
    feedEntry(evaluator, 21);
    RL_CHECK_EQ(evaluator.state(), PresenceState::Present);
    PresenceUpdate update = evaluator.setSecurityContext(false, false, 24);
    RL_CHECK_EQ(update.event, PresenceEvent::BecameNotPresent);
    RL_CHECK_EQ(update.reason, PresenceReason::Unauthorized);
    RL_CHECK_EQ(evaluator.setSecurityContext(false, false, 25).event, PresenceEvent::None);

    evaluator.setSecurityContext(true, false, 100);
    feedEntry(evaluator, 101);
    RL_CHECK_EQ(evaluator.state(), PresenceState::Present);
    update = evaluator.setSecurityContext(true, true, 104);
    RL_CHECK_EQ(update.event, PresenceEvent::BecameNotPresent);
    RL_CHECK_EQ(update.reason, PresenceReason::DiagnosticMode);

    PresenceEvaluator stale_security(testConfig());
    stale_security.setSecurityContext(true, false, 100);
    feedEntry(stale_security, 101);
    RL_CHECK_EQ(stale_security.state(), PresenceState::Present);
    update = stale_security.setSecurityContext(false, false, 99);
    RL_CHECK_EQ(update.event, PresenceEvent::BecameNotPresent);
    RL_CHECK_EQ(stale_security.state(), PresenceState::NotPresent);
    RL_CHECK(!sample(stale_security, 1, 99, 105).sample_accepted);

    stale_security.setSecurityContext(true, false, 200);
    feedEntry(stale_security, 201);
    RL_CHECK_EQ(stale_security.state(), PresenceState::Present);
    update = stale_security.setSecurityContext(true, true, 199);
    RL_CHECK_EQ(update.event, PresenceEvent::BecameNotPresent);
    RL_CHECK_EQ(stale_security.state(), PresenceState::NotPresent);
    RL_CHECK(!sample(stale_security, 1, 99, 205).sample_accepted);
    return true;
}

bool testPresenceConfigurationValidation() {
    PresenceConfig config = PresenceConfig::defaults();
    RL_CHECK(PresenceEvaluator::isConfigValid(config));

    PresenceConfig invalid = config;
    invalid.entry_threshold_mm = invalid.exit_threshold_mm;
    RL_CHECK(!PresenceEvaluator::isConfigValid(invalid));
    invalid = config;
    invalid.median_window_size = 0;
    RL_CHECK(!PresenceEvaluator::isConfigValid(invalid));
    invalid = config;
    invalid.median_window_size = 6;
    RL_CHECK(!PresenceEvaluator::isConfigValid(invalid));
    invalid = config;
    invalid.minimum_valid_samples = 6;
    RL_CHECK(!PresenceEvaluator::isConfigValid(invalid));
    invalid = config;
    invalid.required_entry_samples = 2;
    RL_CHECK(!PresenceEvaluator::isConfigValid(invalid));
    invalid = config;
    invalid.required_decreasing_steps = 3;
    RL_CHECK(!PresenceEvaluator::isConfigValid(invalid));
    invalid = config;
    invalid.required_exit_samples = 0;
    RL_CHECK(!PresenceEvaluator::isConfigValid(invalid));
    invalid = config;
    invalid.stale_timeout_ms = 0;
    RL_CHECK(!PresenceEvaluator::isConfigValid(invalid));

    PresenceEvaluator evaluator(config);
    evaluator.setSecurityContext(true, false, 0);
    feedEntry(evaluator, 1);
    RL_CHECK_EQ(evaluator.state(), PresenceState::Present);
    RL_CHECK(!evaluator.configure(invalid));
    RL_CHECK_EQ(evaluator.state(), PresenceState::Present);
    return true;
}

extern size_t g_cpp_allocation_count;

bool testCoreOperationsDoNotAllocate() {
    const size_t before = g_cpp_allocation_count;

    Alias alias = {};
    RL_CHECK_EQ(
        assignAlias(
            alias,
            reinterpret_cast<const uint8_t *>("No heap"),
            sizeof("No heap") - 1U,
            true
        ),
        AliasStatus::Valid
    );
    RegistrationRegistry registry;
    const RegistrationRequest request = registrationRequest(1, 2, alias, 1);
    RL_CHECK_EQ(registry.submitRequest(request).status, RegistryStatus::Applied);
    RL_CHECK_EQ(
        registry.applyDecision(request.device_id, request.request_id, RegistrationDecision::Approve, 1).status,
        RegistryStatus::Applied
    );

    ReplayWindow replay;
    RL_CHECK(replay.beginEpoch(1));
    RL_CHECK_EQ(replay.observe(1, 1, messageFingerprint(1)), ReplayStatus::Accepted);

    LeaseScheduler scheduler;
    RL_CHECK_EQ(scheduler.upsertDevice(request.device_id, true, 100), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(request.device_id, 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.onRoundBoundary(0, RoundOutcome::None).action, SchedulerAction::Acquired);

    PresenceEvaluator presence(testConfig());
    presence.setSecurityContext(true, false, 0);
    feedEntry(presence, 1);
    RL_CHECK_EQ(presence.state(), PresenceState::Present);

    RL_CHECK_EQ(g_cpp_allocation_count, before);
    return true;
}
