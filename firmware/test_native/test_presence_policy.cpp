#include "test_support.h"

#include "rangelink_production/presence_policy.h"

using namespace rangelink::core;
using namespace rangelink::production;

bool testProductionPresenceThresholdPolicy() {
    PresenceConfig config = {};
    RL_CHECK(!makeProductionPresenceConfig(99, config));
    RL_CHECK(makeProductionPresenceConfig(100, config));
    RL_CHECK_EQ(config.entry_threshold_mm, 100U);
    RL_CHECK_EQ(config.exit_threshold_mm, 400U);
    RL_CHECK_EQ(config.quality_floor, 0);
    RL_CHECK_EQ(config.median_window_size, 5U);
    RL_CHECK_EQ(config.minimum_valid_samples, 3U);
    RL_CHECK_EQ(config.required_entry_samples, 3U);
    RL_CHECK_EQ(config.required_decreasing_steps, 0U);
    RL_CHECK_EQ(config.required_exit_samples, 3U);
    RL_CHECK_EQ(config.stale_timeout_ms, 3000U);
    RL_CHECK_EQ(config.cooldown_ms, 5000U);
    RL_CHECK(makeProductionPresenceConfig(30000, config));
    RL_CHECK_EQ(config.entry_threshold_mm, 30000U);
    RL_CHECK_EQ(config.exit_threshold_mm, 30300U);
    RL_CHECK(PresenceEvaluator::isConfigValid(config));
    RL_CHECK(!makeProductionPresenceConfig(30001, config));
    return true;
}

bool testProductionPresenceSignedAndStationary() {
    PresenceConfig config = {};
    RL_CHECK(makeProductionPresenceConfig(1500, config));
    PresenceEvaluator evaluator(config);
    evaluator.setSecurityContext(true, false, 0);
    // A phone already inside the threshold is present without inventing an
    // approach trend. One invalid exchange still breaks entry evidence.
    evaluator.addSample({800, 90, true, 100});
    evaluator.addSample({0, 90, false, 200});
    evaluator.addSample({800, 90, true, 300});
    evaluator.addSample({810, 90, true, 400});
    RL_CHECK_EQ(evaluator.state(), PresenceState::NotPresent);
    RL_CHECK_EQ(evaluator.addSample({800, 90, true, 500}).event,
                PresenceEvent::BecamePresent);

    // Signed close-range measurements remain valid, preserve their median,
    // and refresh the stale clock instead of wrapping to a huge distance.
    evaluator.addSample({-234, 90, true, 1000});
    evaluator.addSample({-120, 90, true, 2000});
    const PresenceUpdate close = evaluator.addSample({-310, 90, true, 3000});
    RL_CHECK(close.sample_accepted);
    RL_CHECK_EQ(close.state, PresenceState::Present);
    RL_CHECK_EQ(close.filtered_distance_mm, -120);
    RL_CHECK_EQ(evaluator.tick(5999).state, PresenceState::Present);
    RL_CHECK_EQ(evaluator.tick(6000).reason, PresenceReason::Stale);

    // After stale cooldown, a stationary negative distance also re-enters.
    evaluator.addSample({-50, 90, true, 11000});
    evaluator.addSample({-50, 90, true, 11100});
    RL_CHECK_EQ(evaluator.addSample({-50, 90, true, 11200}).event,
                PresenceEvent::BecamePresent);
    for (uint64_t index = 0; index < 5; ++index) {
        evaluator.addSample({2000, 90, true, 11300 + index * 100});
    }
    RL_CHECK_EQ(evaluator.state(), PresenceState::NotPresent);
    evaluator.setSecurityContext(false, false, 12000);
    RL_CHECK(!evaluator.addSample({-100, 100, true, 12100}).sample_accepted);
    return true;
}
