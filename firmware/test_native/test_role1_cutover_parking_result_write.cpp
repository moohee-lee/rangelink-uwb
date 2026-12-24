#include "test_support.h"

#include "rangelink_production/role1_cutover_parking_result_write.h"

using namespace rangelink::production;

namespace {

class FakeCutoverLoop final {
public:
    FakeCutoverLoop()
        : tracker(), listener_running(true), durable_request_pending(true),
          advance_required(false), uncertainty(false), written_callbacks(0),
          uncertain_callbacks(0) {}

    bool queue(size_t framed_bytes) { return tracker.begin(framed_bytes); }

    void pump(int64_t result, bool want_io = false) {
        const Role1CutoverParkingResultWriteStatus status =
            tracker.observe(result, want_io);
        if (status ==
            Role1CutoverParkingResultWriteStatus::ExactFullWrite) {
            ++written_callbacks;
            advance_required = durable_request_pending;
            listener_running = false;
        } else if (status ==
                   Role1CutoverParkingResultWriteStatus::Uncertain) {
            ++uncertain_callbacks;
            uncertainty = true;
            advance_required = false;
            listener_running = false;
        }
    }

    Role1CutoverParkingResultWriteTracker tracker;
    bool listener_running;
    bool durable_request_pending;
    bool advance_required;
    bool uncertainty;
    size_t written_callbacks;
    size_t uncertain_callbacks;
};

} // namespace

bool testRole1CutoverParkingResultWriteOrdering() {
    // Durable staging and queueing alone must not authorize teardown/advance.
    FakeCutoverLoop queued;
    RL_CHECK(queued.queue(17));
    RL_CHECK(queued.durable_request_pending);
    RL_CHECK(!queued.advance_required);
    RL_CHECK(queued.listener_running);
    RL_CHECK_EQ(queued.written_callbacks, 0U);
    RL_CHECK_EQ(queued.uncertain_callbacks, 0U);

    // A positive partial write remains pending. A later zero/failure turns
    // the already-durable request into uncertain-restart and closes ingress.
    FakeCutoverLoop partial;
    RL_CHECK(partial.queue(17));
    partial.pump(5);
    RL_CHECK_EQ(partial.tracker.written(), 5U);
    RL_CHECK(!partial.advance_required);
    RL_CHECK(!partial.uncertainty);
    RL_CHECK(partial.listener_running);
    partial.pump(-1, true);
    RL_CHECK_EQ(partial.tracker.written(), 5U);
    RL_CHECK(partial.listener_running);
    partial.pump(0);
    RL_CHECK(!partial.advance_required);
    RL_CHECK(partial.uncertainty);
    RL_CHECK(!partial.listener_running);
    RL_CHECK_EQ(partial.written_callbacks, 0U);
    RL_CHECK_EQ(partial.uncertain_callbacks, 1U);

    // Only the exact complete framed byte count emits Written and enables the
    // subsystem's later synchronous teardown/advance path.
    FakeCutoverLoop complete;
    RL_CHECK(complete.queue(17));
    complete.pump(5);
    complete.pump(12);
    RL_CHECK(complete.advance_required);
    RL_CHECK(!complete.uncertainty);
    RL_CHECK(!complete.listener_running);
    RL_CHECK_EQ(complete.written_callbacks, 1U);
    RL_CHECK_EQ(complete.uncertain_callbacks, 0U);

    FakeCutoverLoop overrun;
    RL_CHECK(overrun.queue(17));
    overrun.pump(18);
    RL_CHECK(overrun.uncertainty);
    RL_CHECK(!overrun.advance_required);
    RL_CHECK(!overrun.listener_running);
    return true;
}

#if defined(RANGELINK_CUTOVER_RESULT_WRITE_STANDALONE)
int main() { return testRole1CutoverParkingResultWriteOrdering() ? 0 : 1; }
#endif
