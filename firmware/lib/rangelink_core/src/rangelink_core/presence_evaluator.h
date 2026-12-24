#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace core {

constexpr size_t kPresenceMaximumMedianWindow = 5;

enum class PresenceState : uint8_t {
    NotPresent = 0,
    Present,
};

enum class PresenceEvent : uint8_t {
    None = 0,
    BecamePresent,
    BecameNotPresent,
};

enum class PresenceReason : uint8_t {
    None = 0,
    EntryEvidence,
    ExitHysteresis,
    Stale,
    Unauthorized,
    DiagnosticMode,
};

struct PresenceConfig {
    uint32_t entry_threshold_mm;
    uint32_t exit_threshold_mm;
    int16_t quality_floor;
    uint8_t median_window_size;
    uint8_t minimum_valid_samples;
    uint8_t required_entry_samples;
    uint8_t required_decreasing_steps;
    uint8_t required_exit_samples;
    uint64_t stale_timeout_ms;
    uint64_t cooldown_ms;

    static PresenceConfig defaults();
};

struct DistanceSample {
    int32_t distance_mm;
    int16_t quality;
    bool valid;
    uint64_t observed_at_ms;
};

struct PresenceUpdate {
    PresenceEvent event;
    PresenceReason reason;
    PresenceState state;
    bool sample_accepted;
    bool has_filtered_distance;
    int32_t filtered_distance_mm;
};

class PresenceEvaluator {
public:
    PresenceEvaluator();
    explicit PresenceEvaluator(const PresenceConfig &config);

    bool configure(const PresenceConfig &config);
    static bool isConfigValid(const PresenceConfig &config);

    PresenceUpdate setSecurityContext(
        bool authorized,
        bool diagnostic_mode,
        uint64_t now_ms
    );
    PresenceUpdate addSample(const DistanceSample &sample);
    PresenceUpdate tick(uint64_t now_ms);

    PresenceState state() const;
    bool authorized() const;
    bool diagnosticMode() const;
    bool hasFilteredDistance() const;
    int32_t filteredDistanceMm() const;

private:
    PresenceConfig config_;
    PresenceState state_;
    bool authorized_;
    bool diagnostic_mode_;
    bool has_last_clock_;
    uint64_t last_clock_ms_;
    bool has_last_valid_sample_;
    uint64_t last_valid_sample_ms_;
    bool has_previous_distance_;
    int32_t previous_distance_mm_;
    int32_t distances_[kPresenceMaximumMedianWindow];
    uint8_t distance_count_;
    uint8_t distance_cursor_;
    uint8_t entry_sample_count_;
    uint8_t decreasing_step_count_;
    uint8_t exit_sample_count_;
    uint64_t next_entry_allowed_ms_;
    bool has_filtered_distance_;
    int32_t filtered_distance_mm_;

    void resetEvidence();
    void resetSamples();
    bool advanceClock(uint64_t now_ms);
    void appendDistance(int32_t distance_mm);
    int32_t calculateMedian() const;
    PresenceUpdate currentUpdate(bool sample_accepted) const;
    PresenceUpdate transitionToPresent();
    PresenceUpdate transitionToNotPresent(PresenceReason reason, uint64_t now_ms);
    PresenceUpdate expireIfStale(uint64_t now_ms);
};

} // namespace core
} // namespace rangelink
