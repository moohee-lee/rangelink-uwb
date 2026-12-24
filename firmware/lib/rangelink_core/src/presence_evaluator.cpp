#include "rangelink_core/presence_evaluator.h"

#include <string.h>

#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace core {

PresenceConfig PresenceConfig::defaults() {
    PresenceConfig config = {};
    config.entry_threshold_mm = 1500;
    config.exit_threshold_mm = 1800;
    config.quality_floor = 0;
    config.median_window_size = 5;
    config.minimum_valid_samples = 3;
    config.required_entry_samples = 3;
    config.required_decreasing_steps = 2;
    config.required_exit_samples = 3;
    config.stale_timeout_ms = 3000;
    config.cooldown_ms = 5000;
    return config;
}

PresenceEvaluator::PresenceEvaluator() : PresenceEvaluator(PresenceConfig::defaults()) {}

PresenceEvaluator::PresenceEvaluator(const PresenceConfig &config)
    : config_(PresenceConfig::defaults()),
      state_(PresenceState::NotPresent),
      authorized_(false),
      diagnostic_mode_(false),
      has_last_clock_(false),
      last_clock_ms_(0),
      has_last_valid_sample_(false),
      last_valid_sample_ms_(0),
      has_previous_distance_(false),
      previous_distance_mm_(0),
      distance_count_(0),
      distance_cursor_(0),
      entry_sample_count_(0),
      decreasing_step_count_(0),
      exit_sample_count_(0),
      next_entry_allowed_ms_(0),
      has_filtered_distance_(false),
      filtered_distance_mm_(0) {
    memset(distances_, 0, sizeof(distances_));
    configure(config);
}

bool PresenceEvaluator::isConfigValid(const PresenceConfig &config) {
    return config.entry_threshold_mm < config.exit_threshold_mm &&
           config.median_window_size > 0 &&
           config.median_window_size <= kPresenceMaximumMedianWindow &&
           config.minimum_valid_samples > 0 &&
           config.minimum_valid_samples <= config.median_window_size &&
           config.required_entry_samples >= config.minimum_valid_samples &&
           config.required_entry_samples <= config.median_window_size &&
           config.required_decreasing_steps < config.required_entry_samples &&
           config.required_exit_samples > 0 &&
           config.required_exit_samples <= config.median_window_size &&
           config.stale_timeout_ms > 0;
}

bool PresenceEvaluator::configure(const PresenceConfig &config) {
    if (!isConfigValid(config)) return false;
    config_ = config;
    state_ = PresenceState::NotPresent;
    authorized_ = false;
    diagnostic_mode_ = false;
    has_last_clock_ = false;
    last_clock_ms_ = 0;
    next_entry_allowed_ms_ = 0;
    resetSamples();
    return true;
}

void PresenceEvaluator::resetEvidence() {
    entry_sample_count_ = 0;
    decreasing_step_count_ = 0;
    exit_sample_count_ = 0;
    has_previous_distance_ = false;
    previous_distance_mm_ = 0;
}

void PresenceEvaluator::resetSamples() {
    volatile int32_t *cursor = distances_;
    for (size_t index = 0; index < kPresenceMaximumMedianWindow; ++index) cursor[index] = 0;
    distance_count_ = 0;
    distance_cursor_ = 0;
    has_last_valid_sample_ = false;
    last_valid_sample_ms_ = 0;
    has_filtered_distance_ = false;
    filtered_distance_mm_ = 0;
    resetEvidence();
}

bool PresenceEvaluator::advanceClock(uint64_t now_ms) {
    if (has_last_clock_ && now_ms < last_clock_ms_) return false;
    has_last_clock_ = true;
    last_clock_ms_ = now_ms;
    return true;
}

void PresenceEvaluator::appendDistance(int32_t distance_mm) {
    distances_[distance_cursor_] = distance_mm;
    distance_cursor_ = static_cast<uint8_t>(
        (distance_cursor_ + 1U) % config_.median_window_size
    );
    if (distance_count_ < config_.median_window_size) ++distance_count_;
    filtered_distance_mm_ = calculateMedian();
    has_filtered_distance_ = true;
}

int32_t PresenceEvaluator::calculateMedian() const {
    int32_t sorted[kPresenceMaximumMedianWindow] = {};
    for (uint8_t index = 0; index < distance_count_; ++index) sorted[index] = distances_[index];
    for (uint8_t index = 1; index < distance_count_; ++index) {
        const int32_t value = sorted[index];
        uint8_t cursor = index;
        while (cursor > 0 && sorted[cursor - 1U] > value) {
            sorted[cursor] = sorted[cursor - 1U];
            --cursor;
        }
        sorted[cursor] = value;
    }
    return sorted[distance_count_ / 2U];
}

PresenceUpdate PresenceEvaluator::currentUpdate(bool sample_accepted) const {
    PresenceUpdate update = {};
    update.event = PresenceEvent::None;
    update.reason = PresenceReason::None;
    update.state = state_;
    update.sample_accepted = sample_accepted;
    update.has_filtered_distance = has_filtered_distance_;
    update.filtered_distance_mm = filtered_distance_mm_;
    return update;
}

PresenceUpdate PresenceEvaluator::transitionToPresent() {
    state_ = PresenceState::Present;
    entry_sample_count_ = 0;
    decreasing_step_count_ = 0;
    exit_sample_count_ = 0;
    PresenceUpdate update = currentUpdate(true);
    update.event = PresenceEvent::BecamePresent;
    update.reason = PresenceReason::EntryEvidence;
    return update;
}

PresenceUpdate PresenceEvaluator::transitionToNotPresent(
    PresenceReason reason,
    uint64_t now_ms
) {
    const bool changed = state_ == PresenceState::Present;
    state_ = PresenceState::NotPresent;
    if (changed) {
        next_entry_allowed_ms_ = saturatingAddMilliseconds(now_ms, config_.cooldown_ms);
    }
    resetSamples();
    PresenceUpdate update = currentUpdate(false);
    if (changed) {
        update.event = PresenceEvent::BecameNotPresent;
        update.reason = reason;
    }
    return update;
}

PresenceUpdate PresenceEvaluator::expireIfStale(uint64_t now_ms) {
    if (!has_last_valid_sample_ || now_ms - last_valid_sample_ms_ < config_.stale_timeout_ms) {
        return currentUpdate(false);
    }
    if (state_ == PresenceState::Present) {
        return transitionToNotPresent(PresenceReason::Stale, now_ms);
    }
    resetSamples();
    return currentUpdate(false);
}

PresenceUpdate PresenceEvaluator::setSecurityContext(
    bool authorized,
    bool diagnostic_mode,
    uint64_t now_ms
) {
    // Authorization loss and diagnostic mode are fail-closed controls, not
    // ranging observations. They must take effect even if a caller supplies a
    // stale timestamp; keep the evaluator clock monotonic for cooldown math.
    if (!authorized || diagnostic_mode) {
        const uint64_t effective_now = has_last_clock_ && now_ms < last_clock_ms_
            ? last_clock_ms_
            : now_ms;
        if (!has_last_clock_ || effective_now > last_clock_ms_) {
            has_last_clock_ = true;
            last_clock_ms_ = effective_now;
        }
        authorized_ = authorized;
        diagnostic_mode_ = diagnostic_mode;
        const PresenceReason reason = diagnostic_mode_
            ? PresenceReason::DiagnosticMode
            : PresenceReason::Unauthorized;
        return transitionToNotPresent(reason, effective_now);
    }

    if (!advanceClock(now_ms)) return currentUpdate(false);
    authorized_ = authorized;
    diagnostic_mode_ = diagnostic_mode;
    return expireIfStale(now_ms);
}

PresenceUpdate PresenceEvaluator::addSample(const DistanceSample &sample) {
    if (!authorized_ || diagnostic_mode_) return currentUpdate(false);
    if (!advanceClock(sample.observed_at_ms)) return currentUpdate(false);

    if (!sample.valid || sample.quality < config_.quality_floor) {
        if (state_ == PresenceState::NotPresent) resetEvidence();
        return expireIfStale(sample.observed_at_ms);
    }

    const bool had_previous_distance = has_previous_distance_;
    const int32_t previous_distance = previous_distance_mm_;
    appendDistance(sample.distance_mm);
    has_last_valid_sample_ = true;
    last_valid_sample_ms_ = sample.observed_at_ms;

    if (state_ == PresenceState::NotPresent) {
        if (static_cast<int64_t>(sample.distance_mm) <= config_.entry_threshold_mm &&
            static_cast<int64_t>(filtered_distance_mm_) <= config_.entry_threshold_mm) {
            if (entry_sample_count_ == 0) {
                entry_sample_count_ = 1;
                decreasing_step_count_ = 0;
            } else if (config_.required_decreasing_steps == 0 ||
                       (had_previous_distance && sample.distance_mm < previous_distance)) {
                if (entry_sample_count_ != UINT8_MAX) ++entry_sample_count_;
                if (had_previous_distance && sample.distance_mm < previous_distance &&
                    decreasing_step_count_ != UINT8_MAX) ++decreasing_step_count_;
            } else {
                entry_sample_count_ = 1;
                decreasing_step_count_ = 0;
            }
        } else {
            entry_sample_count_ = 0;
            decreasing_step_count_ = 0;
        }
        previous_distance_mm_ = sample.distance_mm;
        has_previous_distance_ = true;

        const bool enough_samples = distance_count_ >= config_.minimum_valid_samples;
        const bool enough_entry_evidence =
            entry_sample_count_ >= config_.required_entry_samples;
        const bool decreasing =
            decreasing_step_count_ >= config_.required_decreasing_steps;
        const bool cooldown_complete = sample.observed_at_ms >= next_entry_allowed_ms_;
        if (enough_samples && enough_entry_evidence && decreasing && cooldown_complete) {
            return transitionToPresent();
        }
        return currentUpdate(true);
    }

    previous_distance_mm_ = sample.distance_mm;
    has_previous_distance_ = true;
    if (distance_count_ >= config_.minimum_valid_samples &&
        static_cast<int64_t>(filtered_distance_mm_) >= config_.exit_threshold_mm) {
        if (exit_sample_count_ != UINT8_MAX) ++exit_sample_count_;
    } else {
        exit_sample_count_ = 0;
    }
    if (exit_sample_count_ >= config_.required_exit_samples) {
        PresenceUpdate update = transitionToNotPresent(
            PresenceReason::ExitHysteresis,
            sample.observed_at_ms
        );
        update.sample_accepted = true;
        return update;
    }
    return currentUpdate(true);
}

PresenceUpdate PresenceEvaluator::tick(uint64_t now_ms) {
    if (!authorized_ || diagnostic_mode_) return currentUpdate(false);
    if (!advanceClock(now_ms)) return currentUpdate(false);
    return expireIfStale(now_ms);
}

PresenceState PresenceEvaluator::state() const {
    return state_;
}

bool PresenceEvaluator::authorized() const {
    return authorized_;
}

bool PresenceEvaluator::diagnosticMode() const {
    return diagnostic_mode_;
}

bool PresenceEvaluator::hasFilteredDistance() const {
    return has_filtered_distance_;
}

int32_t PresenceEvaluator::filteredDistanceMm() const {
    return filtered_distance_mm_;
}

} // namespace core
} // namespace rangelink
