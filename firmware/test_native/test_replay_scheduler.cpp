#include "test_support.h"

#include <limits.h>

using namespace rangelink::core;
using namespace test_support;

bool testReplayWindowOrderingAndDuplicates() {
    ReplayWindow window;
    const MessageFingerprint first = messageFingerprint(1);
    const MessageFingerprint second = messageFingerprint(2);
    const MessageFingerprint changed = messageFingerprint(3);

    RL_CHECK_EQ(window.observe(1, 1, first), ReplayStatus::NotInitialized);
    RL_CHECK(window.beginEpoch(7));
    RL_CHECK_EQ(window.observe(7, 2, first), ReplayStatus::SequenceGap);
    RL_CHECK_EQ(window.highestSequence(), 0U);
    RL_CHECK_EQ(window.observe(7, 1, first), ReplayStatus::Accepted);
    RL_CHECK_EQ(window.observe(7, 1, first), ReplayStatus::CachedDuplicate);
    RL_CHECK_EQ(window.observe(7, 1, changed), ReplayStatus::SequenceConflict);
    RL_CHECK_EQ(window.observe(7, 3, second), ReplayStatus::SequenceGap);
    RL_CHECK_EQ(window.highestSequence(), 1U);
    RL_CHECK_EQ(window.observe(7, 2, second), ReplayStatus::Accepted);
    RL_CHECK_EQ(window.observe(7, 2, second), ReplayStatus::CachedDuplicate);
    RL_CHECK_EQ(window.highestSequence(), 2U);
    RL_CHECK_EQ(window.seenBitmap() & UINT64_C(0x3), UINT64_C(0x3));
    return true;
}

bool testReplayWindowEpochAndBounds() {
    ReplayWindow window;
    const MessageFingerprint fingerprint = messageFingerprint(9);
    RL_CHECK(!window.beginEpoch(0));
    RL_CHECK(window.beginEpoch(4));
    RL_CHECK(!window.beginEpoch(4));
    RL_CHECK(!window.beginEpoch(3));
    RL_CHECK_EQ(window.observe(3, 1, fingerprint), ReplayStatus::StaleEpoch);
    RL_CHECK_EQ(window.observe(5, 1, fingerprint), ReplayStatus::FutureEpoch);
    RL_CHECK_EQ(window.observe(4, 0, fingerprint), ReplayStatus::InvalidSequence);

    for (uint64_t sequence = 1; sequence <= 65; ++sequence) {
        RL_CHECK_EQ(window.observe(4, sequence, fingerprint), ReplayStatus::Accepted);
    }
    RL_CHECK_EQ(window.observe(4, 1, fingerprint), ReplayStatus::TooOld);
    RL_CHECK_EQ(window.observe(4, 2, fingerprint), ReplayStatus::CachedDuplicate);
    RL_CHECK_EQ(window.observe(4, 67, fingerprint), ReplayStatus::SequenceGap);
    RL_CHECK_EQ(window.highestSequence(), 65U);

    RL_CHECK(window.beginEpoch(5));
    RL_CHECK_EQ(window.highestSequence(), 0U);
    RL_CHECK_EQ(window.observe(5, UINT64_MAX, fingerprint), ReplayStatus::SequenceGap);
    RL_CHECK_EQ(window.highestSequence(), 0U);
    RL_CHECK_EQ(window.observe(5, 1, fingerprint), ReplayStatus::Accepted);

    // Distinct fingerprints across several ring wraps must not alias an evicted slot.
    RL_CHECK(window.beginEpoch(6));
    for (uint64_t sequence = 1; sequence <= 257; ++sequence) {
        const MessageFingerprint current = messageFingerprint(static_cast<uint8_t>(sequence));
        RL_CHECK_EQ(window.observe(6, sequence, current), ReplayStatus::Accepted);
        const uint64_t oldest = sequence > 63 ? sequence - 63 : 1;
        for (uint64_t retained = oldest; retained <= sequence; ++retained) {
            const MessageFingerprint expected = messageFingerprint(static_cast<uint8_t>(retained));
            const MessageFingerprint different = messageFingerprint(static_cast<uint8_t>(retained + 1));
            RL_CHECK_EQ(window.observe(6, retained, expected), ReplayStatus::CachedDuplicate);
            RL_CHECK_EQ(window.observe(6, retained, different), ReplayStatus::SequenceConflict);
        }
        if (sequence > 64) {
            RL_CHECK_EQ(window.observe(6, sequence - 64, current), ReplayStatus::TooOld);
        }
        RL_CHECK_EQ(window.highestSequence(), sequence);
    }
    return true;
}

bool testSchedulerFairRoundBoundaryRotation() {
    LeaseScheduler scheduler(1);
    const DeviceId first = fixedValue<DeviceId>(1);
    const DeviceId second = fixedValue<DeviceId>(2);
    const DeviceId third = fixedValue<DeviceId>(3);
    RL_CHECK_EQ(scheduler.upsertDevice(first, true, 1000), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.upsertDevice(second, true, 1000), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.upsertDevice(third, true, 1000), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(first, 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(second, 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(third, 0), LeaseRequestStatus::Accepted);

    SchedulerDecision decision = scheduler.onRoundBoundary(0, RoundOutcome::None);
    RL_CHECK_EQ(decision.action, SchedulerAction::Acquired);
    RL_CHECK(fixedBytesEqual(decision.active_device, first));

    decision = scheduler.onRoundBoundary(10, RoundOutcome::Success);
    RL_CHECK_EQ(decision.action, SchedulerAction::Switched);
    RL_CHECK(fixedBytesEqual(decision.previous_device, first));
    RL_CHECK(fixedBytesEqual(decision.active_device, second));

    decision = scheduler.onRoundBoundary(20, RoundOutcome::Success);
    RL_CHECK(fixedBytesEqual(decision.active_device, third));
    decision = scheduler.onRoundBoundary(30, RoundOutcome::Success);
    RL_CHECK(fixedBytesEqual(decision.active_device, first));

    LeaseScheduler two_rounds(2);
    RL_CHECK_EQ(two_rounds.upsertDevice(first, true, 1000), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(two_rounds.upsertDevice(second, true, 1000), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(two_rounds.requestLease(first, 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(two_rounds.requestLease(second, 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(two_rounds.onRoundBoundary(0, RoundOutcome::None).action, SchedulerAction::Acquired);
    RL_CHECK_EQ(two_rounds.onRoundBoundary(1, RoundOutcome::Success).action, SchedulerAction::Continued);
    RL_CHECK_EQ(two_rounds.onRoundBoundary(2, RoundOutcome::Success).action, SchedulerAction::Switched);
    RL_CHECK(fixedBytesEqual(*two_rounds.activeDevice(), second));
    return true;
}

bool testSchedulerTimeoutAndErrorIsolation() {
    LeaseScheduler scheduler;
    const DeviceId first = fixedValue<DeviceId>(10);
    const DeviceId second = fixedValue<DeviceId>(20);
    const DeviceId third = fixedValue<DeviceId>(30);
    RL_CHECK_EQ(scheduler.upsertDevice(first, true, 1000), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.upsertDevice(second, true, 1000), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.upsertDevice(third, true, 1000), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(first, 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(second, 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(third, 0), LeaseRequestStatus::Accepted);
    RL_CHECK(fixedBytesEqual(scheduler.onRoundBoundary(0, RoundOutcome::None).active_device, first));

    SchedulerDecision decision = scheduler.onRoundBoundary(1, RoundOutcome::Timeout);
    RL_CHECK_EQ(decision.action, SchedulerAction::Switched);
    RL_CHECK(fixedBytesEqual(decision.active_device, second));
    LeaseDeviceSnapshot snapshot = {};
    RL_CHECK(scheduler.snapshot(first, snapshot));
    RL_CHECK_EQ(snapshot.timeout_count, 1U);
    RL_CHECK(!snapshot.requested);

    decision = scheduler.onRoundBoundary(2, RoundOutcome::ProtocolError);
    RL_CHECK(fixedBytesEqual(decision.active_device, third));
    RL_CHECK(scheduler.snapshot(second, snapshot));
    RL_CHECK_EQ(snapshot.protocol_error_count, 1U);
    RL_CHECK(!snapshot.requested);

    RL_CHECK_EQ(scheduler.requestLease(first, 3), LeaseRequestStatus::Accepted);
    decision = scheduler.onRoundBoundary(3, RoundOutcome::Success);
    RL_CHECK(fixedBytesEqual(decision.active_device, first));
    return true;
}

bool testSchedulerEligibilityRemovalAndCapacity() {
    LeaseScheduler scheduler;
    DeviceId devices[kLeaseSchedulerCapacity + 1] = {};
    for (uint8_t index = 0; index < kLeaseSchedulerCapacity + 1; ++index) {
        devices[index] = fixedValue<DeviceId>(static_cast<uint8_t>(50U + index));
    }
    for (uint8_t index = 0; index < kLeaseSchedulerCapacity; ++index) {
        RL_CHECK_EQ(scheduler.upsertDevice(devices[index], true, 100), LeaseRequestStatus::Accepted);
    }
    RL_CHECK_EQ(
        scheduler.upsertDevice(devices[kLeaseSchedulerCapacity], true, 100),
        LeaseRequestStatus::CapacityFull
    );
    RL_CHECK_EQ(scheduler.deviceCount(), kLeaseSchedulerCapacity);

    RL_CHECK_EQ(scheduler.requestLease(devices[0], 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(devices[1], 0), LeaseRequestStatus::Accepted);
    RL_CHECK(fixedBytesEqual(scheduler.onRoundBoundary(0, RoundOutcome::None).active_device, devices[0]));

    RL_CHECK(scheduler.setEligible(devices[0], false));
    RL_CHECK(scheduler.hasActiveDevice());
    RL_CHECK(fixedBytesEqual(*scheduler.activeDevice(), devices[0]));
    // The radio owner is only replaced at a complete round boundary.
    SchedulerDecision decision = scheduler.onRoundBoundary(1, RoundOutcome::None);
    RL_CHECK_EQ(decision.action, SchedulerAction::Switched);
    RL_CHECK(fixedBytesEqual(decision.active_device, devices[1]));

    RL_CHECK(scheduler.removeDevice(devices[1]));
    RL_CHECK_EQ(scheduler.deviceCount(), kLeaseSchedulerCapacity);
    decision = scheduler.onRoundBoundary(2, RoundOutcome::None);
    RL_CHECK_EQ(decision.action, SchedulerAction::Released);
    RL_CHECK_EQ(scheduler.deviceCount(), kLeaseSchedulerCapacity - 1U);
    RL_CHECK_EQ(
        scheduler.upsertDevice(devices[kLeaseSchedulerCapacity], false, 100),
        LeaseRequestStatus::Accepted
    );
    RL_CHECK_EQ(
        scheduler.requestLease(devices[kLeaseSchedulerCapacity], 2),
        LeaseRequestStatus::NotEligible
    );
    return true;
}

bool testSchedulerLeaseExpiryAndSaturation() {
    LeaseScheduler scheduler;
    const DeviceId expiring = fixedValue<DeviceId>(90);
    const DeviceId survivor = fixedValue<DeviceId>(91);
    RL_CHECK_EQ(scheduler.upsertDevice(expiring, true, 10), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.upsertDevice(survivor, true, 100), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(expiring, 0), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(scheduler.requestLease(survivor, 0), LeaseRequestStatus::Accepted);
    RL_CHECK(fixedBytesEqual(scheduler.onRoundBoundary(0, RoundOutcome::None).active_device, expiring));
    SchedulerDecision decision = scheduler.onRoundBoundary(10, RoundOutcome::Success);
    RL_CHECK_EQ(decision.action, SchedulerAction::Switched);
    RL_CHECK(fixedBytesEqual(decision.active_device, survivor));

    LeaseScheduler saturation;
    const DeviceId device = fixedValue<DeviceId>(100);
    RL_CHECK_EQ(saturation.upsertDevice(device, true, 50), LeaseRequestStatus::Accepted);
    RL_CHECK_EQ(saturation.requestLease(device, UINT64_MAX - 10U), LeaseRequestStatus::Accepted);
    LeaseDeviceSnapshot snapshot = {};
    RL_CHECK(saturation.snapshot(device, snapshot));
    RL_CHECK_EQ(snapshot.expires_at_ms, UINT64_MAX);
    RL_CHECK_EQ(
        saturation.onRoundBoundary(UINT64_MAX - 1U, RoundOutcome::None).action,
        SchedulerAction::Acquired
    );
    RL_CHECK_EQ(
        saturation.onRoundBoundary(UINT64_MAX, RoundOutcome::Success).action,
        SchedulerAction::Released
    );
    return true;
}
