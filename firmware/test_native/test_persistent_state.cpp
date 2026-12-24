#include "test_support.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/persistent_state.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

// Compatibility tripwires for the fixed-width schemas. C1 hardening must not
// change either image layout or silently consume the remaining v4 headroom.
constexpr size_t kPersistentV4FixtureBytes = 17785;
constexpr size_t kPersistentV3FixtureBytes = 12593;

class MemoryBlobStore final : public StateBlobStore {
public:
    MemoryBlobStore()
        : fail_reads(false), fail_writes(false), tear_next_write(false),
          read_calls(0), fail_on_read_call(0), substitute_on_read_call(0),
          substitute_slot(0), substitute_image(nullptr), substitute_length(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readSlot(uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        length = 0;
        ++read_calls;
        if (fail_reads || read_calls == fail_on_read_call || slot > 1) {
            return false;
        }
        if (read_calls == substitute_on_read_call && slot == substitute_slot) {
            if (substitute_image == nullptr || substitute_length > capacity) {
                return false;
            }
            memcpy(output, substitute_image, substitute_length);
            length = substitute_length;
            return true;
        }
        if (lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeSlot(uint8_t slot, const uint8_t *input, size_t length) override {
        if (fail_writes || slot > 1 || length > sizeof(images[slot])) return false;
        size_t stored_length = length;
        if (tear_next_write) {
            tear_next_write = false;
            stored_length = length / 2U;
        }
        memcpy(images[slot], input, stored_length);
        lengths[slot] = stored_length;
        return true;
    }

    uint8_t images[2][kPersistentImageMaximumBytes];
    size_t lengths[2];
    bool fail_reads;
    bool fail_writes;
    bool tear_next_write;
    size_t read_calls;
    size_t fail_on_read_call;
    size_t substitute_on_read_call;
    uint8_t substitute_slot;
    const uint8_t *substitute_image;
    size_t substitute_length;
};

void fillTombstone(PersistentRegistration &record) {
    memset(&record, 0, sizeof(record));
    record.occupied = true;
    record.tombstone = true;
    record.deleted = true;
    record.state = PersistentRegistrationState::Revoked;
    record.device_id = fixedValue<DeviceId>(7);
    record.registration_id = fixedValue<FixedBytes<16>>(23);
    record.status_generation = 18;
    record.credential_generation = 4;
    record.policy_revision = 9;
    record.updated_at_ms = 123400;
    record.last_seen_ms = 123456;
}

void fillLanOperation(PersistentLanOperationResult &result) {
    memset(&result, 0, sizeof(result));
    result.occupied = true;
    result.kind = PersistentLanOperationKind::RegistrationDecision;
    result.operation_id = fixedValue<RequestId>(71);
    memset(result.operation_hash, 0xD2, sizeof(result.operation_hash));
    result.record_index = 0;
    result.resulting_state = PersistentRegistrationState::Revoked;
    result.resulting_deleted = true;
    result.status_generation = 18;
    result.credential_generation = 4;
    result.board_revision = 15;
    result.policy_revision = 9;
}

void fillPending(PersistentRegistration &record) {
    memset(&record, 0, sizeof(record));
    record.occupied = true;
    record.state = PersistentRegistrationState::Pending;
    record.device_id = fixedValue<DeviceId>(9);
    record.active_request_id = fixedValue<RequestId>(17);
    record.registration_id = fixedValue<FixedBytes<16>>(33);
    record.identity_fingerprint = fixedValue<PublicKeyFingerprint>(49);
    record.identity_public_key[0] = 0x04;
    memset(record.identity_public_key + 1, 0xA1,
           sizeof(record.identity_public_key) - 1U);
    const uint8_t alias[] = {'P', 'h', 'o', 'n', 'e'};
    memcpy(record.alias.bytes, alias, sizeof(alias));
    record.alias.byte_length = sizeof(alias);
    record.alias.scalar_count = sizeof(alias);
    record.alias.nfc_asserted = true;
    record.status_generation = 2;
    record.policy_revision = 1;
    record.threshold_mm = 1800;
    memset(record.capability_digest, 0xC3, sizeof(record.capability_digest));
    record.updated_at_ms = 100000;
    record.pending_expires_at_ms = 160000;
}

void fillPairing(PersistentPairing &pairing) {
    memset(&pairing, 0, sizeof(pairing));
    pairing.claim_code_provisioned = true;
    pairing.claim_consumed = true;
    pairing.pairing_provisioned = true;
    pairing.claim_generation = 3;
    pairing.claim_credential_id = fixedValue<FixedBytes<16>>(41);
    pairing.credential_id = fixedValue<FixedBytes<16>>(41);
    memset(pairing.token_verifier, 0x5A, sizeof(pairing.token_verifier));
    pairing.key_id = 11;
    pairing.epoch = 99;
    pairing.credential_generation = 6;
    pairing.next_receive_sequence = 1;
    pairing.next_transmit_sequence = 1;
}

void fillRequestResult(PersistentRequestResult &result) {
    memset(&result, 0, sizeof(result));
    result.occupied = true;
    result.request_id = fixedValue<RequestId>(61);
    memset(result.body_hash, 0xB4, sizeof(result.body_hash));
    result.result_code = 1;
    result.result_generation = 15;
    result.record_index = 1;
    result.device_id = fixedValue<DeviceId>(9);
    result.registration_id = fixedValue<FixedBytes<16>>(33);
    result.state = PersistentRegistrationState::Pending;
    result.status_generation = 2;
    result.updated_at_ms = 100000;
    result.expires_at_ms = 160000;
}

bool convertV4ImageToV3Fixture(
    const uint8_t *v4,
    size_t v4_length,
    uint8_t *v3,
    size_t capacity,
    size_t &v3_length
) {
    constexpr size_t kHeaderBytes = 40;
    constexpr size_t kV4RegistrationBytes = 292;
    constexpr size_t kV3RegistrationBytes = 291;
    constexpr size_t kRequestResultBytes = 121;
    constexpr size_t kLanOperationResultBytes = 81;
    constexpr size_t kRemovedBytes =
        kPersistentRegistrationCapacity +
        kPersistentLanOperationCacheCapacity * kLanOperationResultBytes;
    v3_length = 0;
    if (v4 == nullptr || v3 == nullptr || v4_length <= kRemovedBytes ||
        v4_length - kRemovedBytes > capacity || readLe16(v4 + 4) != 4U) {
        return false;
    }
    memcpy(v3, v4, kHeaderBytes);
    size_t source = kHeaderBytes;
    size_t target = kHeaderBytes;
    memcpy(v3 + target, v4 + source, 8);
    source += 8;
    target += 8;
    for (size_t index = 0;
         index < kPersistentRegistrationCapacity; ++index) {
        memcpy(v3 + target, v4 + source, 2);
        source += 3;  // v3 had no deleted tombstone flag.
        target += 2;
        memcpy(v3 + target, v4 + source, kV3RegistrationBytes - 2U);
        source += kV4RegistrationBytes - 3U;
        target += kV3RegistrationBytes - 2U;
    }
    const size_t request_bytes =
        kPersistentRequestCacheCapacity * kRequestResultBytes;
    memcpy(v3 + target, v4 + source, request_bytes);
    source += request_bytes +
        kPersistentLanOperationCacheCapacity * kLanOperationResultBytes;
    target += request_bytes;
    if (source > v4_length) return false;
    memcpy(v3 + target, v4 + source, v4_length - source);
    target += v4_length - source;
    v3_length = target;
    writeLe16(v3 + 4, 3);
    writeLe32(v3 + 8, static_cast<uint32_t>(v3_length));
    writeLe32(v3 + 12, static_cast<uint32_t>(v3_length - kHeaderBytes));
    memset(v3 + 32, 0, 4);
    writeLe32(v3 + 32, crc32(v3, v3_length));
    return true;
}

bool encodeMinimalStateImage(
    uint64_t board_epoch,
    uint64_t storage_generation,
    uint64_t board_revision,
    uint8_t output[kPersistentImageMaximumBytes],
    size_t &output_length
) {
    PersistentState state = {};
    initializeEmptyState(state, board_epoch);
    state.storage_generation = storage_generation;
    state.board_revision = board_revision;
    const StateCodecStatus encoded = encodePersistentState(
        state, output, kPersistentImageMaximumBytes, output_length);
    clearPersistentState(state);
    return encoded == StateCodecStatus::Ok;
}

void updateFixtureCrc(uint8_t *image, size_t length) {
    memset(image + 32, 0, 4);
    writeLe32(image + 32, crc32(image, length));
}

} // namespace

bool testPersistentStateRoundTripAndValidation() {
    PersistentState state = {};
    initializeEmptyState(state, 77);
    state.board_revision = 15;
    fillTombstone(state.registrations[0]);
    fillPending(state.registrations[1]);
    fillRequestResult(state.request_results[0]);
    fillLanOperation(state.lan_operation_results[0]);
    fillPairing(state.pairing);

    uint8_t image[kPersistentImageMaximumBytes] = {};
    size_t image_length = 0;
    RL_CHECK_EQ(
        encodePersistentState(state, image, sizeof(image), image_length),
        StateCodecStatus::Ok
    );
    RL_CHECK_EQ(image_length, kPersistentV4FixtureBytes);
    RL_CHECK(image_length < sizeof(image));

    PersistentState decoded = {};
    RL_CHECK_EQ(decodePersistentState(image, image_length, decoded), StateCodecStatus::Ok);
    RL_CHECK_EQ(decoded.storage_generation, state.storage_generation);
    RL_CHECK_EQ(decoded.board_epoch, 77U);
    RL_CHECK(decoded.registrations[0].tombstone);
    RL_CHECK(decoded.registrations[0].deleted);
    RL_CHECK_EQ(decoded.registrations[0].credential_generation, 4U);
    RL_CHECK(memcmp(decoded.registrations[0].registration_id.bytes,
                    state.registrations[0].registration_id.bytes, 16) == 0);
    RL_CHECK(decoded.pairing.claim_consumed);
    RL_CHECK_EQ(decoded.registrations[1].pending_expires_at_ms, 160000U);
    RL_CHECK(memcmp(decoded.registrations[1].capability_digest,
                    state.registrations[1].capability_digest, 32) == 0);
    RL_CHECK_EQ(decoded.request_results[0].status_generation, 2U);
    RL_CHECK(decoded.lan_operation_results[0].occupied);
    RL_CHECK_EQ(
        decoded.lan_operation_results[0].kind,
        PersistentLanOperationKind::RegistrationDecision);

    image[image_length - 1U] ^= 0x01U;
    RL_CHECK_EQ(decodePersistentState(image, image_length, decoded), StateCodecStatus::CrcMismatch);
    image[image_length - 1U] ^= 0x01U;
    image[4] = 1;
    image[5] = 0;
    RL_CHECK_EQ(
        decodePersistentState(image, image_length, decoded),
        StateCodecStatus::CrcMismatch
    );
    updateFixtureCrc(image, image_length);
    RL_CHECK_EQ(
        decodePersistentState(image, image_length, decoded),
        StateCodecStatus::UnsupportedSchema
    );

    PersistentState invalid = state;
    memset(invalid.registrations[0].registration_id.bytes, 0, 16);
    RL_CHECK_EQ(
        encodePersistentState(invalid, image, sizeof(image), image_length),
        StateCodecStatus::InvalidField
    );
    invalid = state;
    invalid.registrations[0].identity_public_key[1] = 1;
    RL_CHECK_EQ(
        encodePersistentState(invalid, image, sizeof(image), image_length),
        StateCodecStatus::InvalidField
    );
    invalid = state;
    memset(invalid.registrations[1].capability_digest, 0, 32);
    RL_CHECK_EQ(
        encodePersistentState(invalid, image, sizeof(image), image_length),
        StateCodecStatus::InvalidField
    );
    invalid = state;
    invalid.registrations[1].pending_expires_at_ms =
        invalid.registrations[1].updated_at_ms;
    RL_CHECK_EQ(
        encodePersistentState(invalid, image, sizeof(image), image_length),
        StateCodecStatus::InvalidField
    );
    clearPersistentState(decoded);
    clearPersistentState(invalid);
    clearPersistentState(state);
    return true;
}

bool testPersistentStateAtomicRecovery() {
    MemoryBlobStore blobs;
    AtomicPersistentStore writer;
    writer.forceScratchAllocationFailureForTesting(true);
    RL_CHECK(!writer.reserveScratchBackingForRuntime());
    RL_CHECK(!writer.scratchBackingAllocatedForTesting());
    writer.forceScratchAllocationFailureForTesting(false);
    for (unsigned index = 0; index < 1000; ++index) {
        RL_CHECK(writer.reserveScratchBackingForRuntime());
    }
    RL_CHECK_EQ(writer.scratchAllocationCountForTesting(), 1U);
    auto scratch = writer.acquireScratchLease();
    RL_CHECK(scratch.valid());
    memset(scratch.data(), 0xa5, scratch.capacity());
    RL_CHECK(!writer.reserveScratchBackingForRuntime());
    RL_CHECK(!writer.acquireScratchLease().valid());
    for (size_t index = 0; index < scratch.capacity(); ++index) {
        RL_CHECK_EQ(scratch.data()[index], 0xa5);
    }
    scratch.release();
    RL_CHECK(writer.reserveScratchBackingForRuntime());
    PersistentState state = {};
    initializeEmptyState(state, 400);
    state.board_revision = 1;
    RL_CHECK_EQ(writer.commit(blobs, state), StateCodecStatus::Ok);
    RL_CHECK_EQ(state.storage_generation, 2U);
    RL_CHECK_EQ(writer.activeSlot(), 0U);

    // AP teardown must be able to restore the arena without changing the root.
    RL_CHECK_EQ(writer.releaseIdleScratchBackingForRuntime(),
                PersistentScratchBackingReleaseStatus::Released);
    RL_CHECK(writer.lastScratchFreeWasZeroForTesting());
    writer.forceScratchAllocationFailureForTesting(true);
    RL_CHECK(!writer.reserveScratchBackingForRuntime());
    RL_CHECK_EQ(writer.activeSlot(), 0U);
    RL_CHECK_EQ(state.storage_generation, 2U);
    writer.forceScratchAllocationFailureForTesting(false);
    RL_CHECK(writer.reserveScratchBackingForRuntime());
    RL_CHECK_EQ(writer.scratchAllocationCountForTesting(), 2U);
    scratch = writer.acquireScratchLease();
    RL_CHECK(scratch.valid());
    for (size_t index = 0; index < scratch.capacity(); ++index) {
        RL_CHECK_EQ(scratch.data()[index], 0);
    }
    scratch.release();

    state.board_revision = 2;
    RL_CHECK_EQ(writer.commit(blobs, state), StateCodecStatus::Ok);
    RL_CHECK_EQ(state.storage_generation, 3U);
    RL_CHECK_EQ(writer.activeSlot(), 1U);

    AtomicPersistentStore reader;
    PersistentState recovered = {};
    RL_CHECK_EQ(reader.load(blobs, recovered), StateCodecStatus::Ok);
    RL_CHECK_EQ(recovered.board_revision, 2U);
    RL_CHECK_EQ(recovered.storage_generation, 3U);

    blobs.images[1][blobs.lengths[1] - 1U] ^= 0x40U;
    AtomicPersistentStore fallback_reader;
    RL_CHECK_EQ(fallback_reader.load(blobs, recovered), StateCodecStatus::Ok);
    RL_CHECK_EQ(recovered.board_revision, 1U);
    RL_CHECK_EQ(recovered.storage_generation, 2U);

    // A simulated power loss writes only half of the inactive image. The
    // readback gate rejects it and the prior slot remains recoverable.
    recovered.board_revision = 3;
    blobs.tear_next_write = true;
    RL_CHECK_EQ(
        fallback_reader.commit(blobs, recovered),
        StateCodecStatus::ReadbackFailure
    );
    RL_CHECK_EQ(recovered.storage_generation, 2U);
    RL_CHECK(fallback_reader.quarantined());
    RL_CHECK(!fallback_reader.loaded());
    RL_CHECK_EQ(
        fallback_reader.commit(blobs, recovered),
        StateCodecStatus::Quarantined);
    AtomicPersistentStore after_power_loss;
    PersistentState final_state = {};
    RL_CHECK_EQ(after_power_loss.load(blobs, final_state), StateCodecStatus::Ok);
    RL_CHECK_EQ(final_state.board_revision, 1U);
    RL_CHECK_EQ(final_state.storage_generation, 2U);

    // Equal generations are only redundant when their complete encoded images
    // are identical. Different valid roots at the same generation are
    // ambiguous and must quarantine the store instead of preferring slot A.
    {
        MemoryBlobStore equal_blobs;
        uint8_t image_a[kPersistentImageMaximumBytes] = {};
        uint8_t image_b[kPersistentImageMaximumBytes] = {};
        size_t length_a = 0;
        size_t length_b = 0;
        RL_CHECK(encodeMinimalStateImage(900, 7, 21, image_a, length_a));
        RL_CHECK(encodeMinimalStateImage(900, 7, 22, image_b, length_b));
        RL_CHECK_EQ(length_a, length_b);
        memcpy(equal_blobs.images[0], image_a, length_a);
        memcpy(equal_blobs.images[1], image_a, length_a);
        equal_blobs.lengths[0] = length_a;
        equal_blobs.lengths[1] = length_a;

        AtomicPersistentStore identical_reader;
        PersistentState identical = {};
        RL_CHECK_EQ(
            identical_reader.load(equal_blobs, identical),
            StateCodecStatus::Ok);
        RL_CHECK(!identical_reader.quarantined());
        RL_CHECK_EQ(identical.board_revision, 21U);

        memcpy(equal_blobs.images[1], image_b, length_b);
        equal_blobs.lengths[1] = length_b;
        AtomicPersistentStore divergent_reader;
        PersistentState divergent = {};
        RL_CHECK_EQ(
            divergent_reader.load(equal_blobs, divergent),
            StateCodecStatus::DivergentSlots);
        RL_CHECK(divergent_reader.quarantined());
        RL_CHECK(!divergent_reader.loaded());
        RL_CHECK_EQ(divergent.storage_generation, 0U);
        RL_CHECK_EQ(
            divergent_reader.commit(equal_blobs, identical),
            StateCodecStatus::Quarantined);

        // A v3 and v4 image may describe the same generation while having
        // different encoded lengths. They are not byte-identical redundant
        // journal entries and therefore remain ambiguous.
        uint8_t image_v3[kPersistentImageMaximumBytes] = {};
        size_t length_v3 = 0;
        RL_CHECK(convertV4ImageToV3Fixture(
            image_a, length_a, image_v3, sizeof(image_v3), length_v3));
        RL_CHECK(length_v3 != length_a);
        memcpy(equal_blobs.images[1], image_v3, length_v3);
        equal_blobs.lengths[1] = length_v3;
        AtomicPersistentStore different_length_reader;
        RL_CHECK_EQ(
            different_length_reader.load(equal_blobs, divergent),
            StateCodecStatus::DivergentSlots);
        RL_CHECK(different_length_reader.quarantined());
        clearPersistentState(divergent);
        clearPersistentState(identical);
    }

    // A valid older slot cannot mask an I/O-unknown or future-schema peer. In
    // either case the unreadable slot may be the newer authoritative root.
    {
        MemoryBlobStore guarded_blobs;
        uint8_t current_image[kPersistentImageMaximumBytes] = {};
        uint8_t future_image[kPersistentImageMaximumBytes] = {};
        size_t current_length = 0;
        RL_CHECK(encodeMinimalStateImage(
            901, 8, 31, current_image, current_length));
        memcpy(guarded_blobs.images[0], current_image, current_length);
        guarded_blobs.lengths[0] = current_length;

        guarded_blobs.fail_on_read_call = 2;
        AtomicPersistentStore io_reader;
        PersistentState guarded = {};
        RL_CHECK_EQ(
            io_reader.load(guarded_blobs, guarded),
            StateCodecStatus::IoFailure);
        RL_CHECK(io_reader.quarantined());
        RL_CHECK(!io_reader.loaded());

        guarded_blobs.read_calls = 0;
        guarded_blobs.fail_on_read_call = 0;
        memcpy(future_image, current_image, current_length);
        writeLe16(future_image + 4, 5);
        memcpy(guarded_blobs.images[1], future_image, current_length);
        guarded_blobs.lengths[1] = current_length;
        AtomicPersistentStore corrupt_version_reader;
        RL_CHECK_EQ(
            corrupt_version_reader.load(guarded_blobs, guarded),
            StateCodecStatus::Ok);
        RL_CHECK(!corrupt_version_reader.quarantined());
        RL_CHECK_EQ(guarded.board_revision, 31U);

        // Once the complete future-schema fixture has a matching CRC it is an
        // authoritative but unsupported image, so falling back would be an
        // unsafe rollback.
        guarded_blobs.read_calls = 0;
        updateFixtureCrc(future_image, current_length);
        memcpy(guarded_blobs.images[1], future_image, current_length);
        guarded_blobs.lengths[1] = current_length;
        AtomicPersistentStore future_reader;
        RL_CHECK_EQ(
            future_reader.load(guarded_blobs, guarded),
            StateCodecStatus::UnsupportedSchema);
        RL_CHECK(future_reader.quarantined());
        RL_CHECK(!future_reader.loaded());
        clearPersistentState(guarded);
    }

    // The selected slot is read twice. A different, independently valid image
    // on the second read must fail the load instead of creating a TOCTOU state.
    {
        MemoryBlobStore racing_blobs;
        uint8_t inspected_image[kPersistentImageMaximumBytes] = {};
        uint8_t raced_image[kPersistentImageMaximumBytes] = {};
        size_t inspected_length = 0;
        size_t raced_length = 0;
        RL_CHECK(encodeMinimalStateImage(
            902, 9, 41, inspected_image, inspected_length));
        RL_CHECK(encodeMinimalStateImage(
            902, 9, 42, raced_image, raced_length));
        memcpy(racing_blobs.images[0], inspected_image, inspected_length);
        racing_blobs.lengths[0] = inspected_length;
        racing_blobs.substitute_on_read_call = 3;
        racing_blobs.substitute_slot = 0;
        racing_blobs.substitute_image = raced_image;
        racing_blobs.substitute_length = raced_length;

        AtomicPersistentStore racing_reader;
        PersistentState raced = {};
        RL_CHECK_EQ(
            racing_reader.load(racing_blobs, raced),
            StateCodecStatus::ReadbackFailure);
        RL_CHECK(racing_reader.quarantined());
        RL_CHECK(!racing_reader.loaded());
        RL_CHECK_EQ(raced.storage_generation, 0U);

        racing_blobs.read_calls = 0;
        racing_blobs.substitute_on_read_call = 0;
        RL_CHECK_EQ(
            racing_reader.load(racing_blobs, raced),
            StateCodecStatus::Ok);
        RL_CHECK(!racing_reader.quarantined());
        RL_CHECK_EQ(raced.board_revision, 41U);
        clearPersistentState(raced);
    }

    // A readback can be a different fully valid image with the same generation
    // and board epoch. Field-only verification accepted this case; the complete
    // encoded-image digest must reject it, quarantine further commits, and let
    // a clean reload recover the image that was actually persisted.
    {
        MemoryBlobStore mismatch_blobs;
        uint8_t initial_image[kPersistentImageMaximumBytes] = {};
        uint8_t wrong_readback[kPersistentImageMaximumBytes] = {};
        size_t initial_length = 0;
        size_t wrong_length = 0;
        RL_CHECK(encodeMinimalStateImage(
            903, 10, 51, initial_image, initial_length));
        RL_CHECK(encodeMinimalStateImage(
            903, 11, 999, wrong_readback, wrong_length));
        memcpy(mismatch_blobs.images[0], initial_image, initial_length);
        mismatch_blobs.lengths[0] = initial_length;

        AtomicPersistentStore mismatch_store;
        PersistentState candidate = {};
        RL_CHECK_EQ(
            mismatch_store.load(mismatch_blobs, candidate),
            StateCodecStatus::Ok);
        candidate.board_revision = 52;
        mismatch_blobs.read_calls = 0;
        mismatch_blobs.substitute_on_read_call = 1;
        mismatch_blobs.substitute_slot = 1;
        mismatch_blobs.substitute_image = wrong_readback;
        mismatch_blobs.substitute_length = wrong_length;
        RL_CHECK_EQ(
            mismatch_store.commit(mismatch_blobs, candidate),
            StateCodecStatus::ReadbackFailure);
        RL_CHECK_EQ(candidate.storage_generation, 10U);
        RL_CHECK(mismatch_store.quarantined());
        RL_CHECK(!mismatch_store.loaded());
        RL_CHECK_EQ(
            mismatch_store.commit(mismatch_blobs, candidate),
            StateCodecStatus::Quarantined);

        mismatch_blobs.read_calls = 0;
        mismatch_blobs.substitute_on_read_call = 0;
        RL_CHECK_EQ(
            mismatch_store.load(mismatch_blobs, candidate),
            StateCodecStatus::Ok);
        RL_CHECK(!mismatch_store.quarantined());
        RL_CHECK_EQ(candidate.storage_generation, 11U);
        RL_CHECK_EQ(candidate.board_revision, 52U);
        clearPersistentState(candidate);
    }

    clearPersistentState(final_state);
    clearPersistentState(recovered);
    clearPersistentState(state);
    return true;
}

bool testPersistentStateV3Migration() {
    PersistentState original = {};
    initializeEmptyState(original, 808);
    original.board_revision = 18;
    fillTombstone(original.registrations[0]);
    fillPending(original.registrations[1]);

    uint8_t v4[kPersistentImageMaximumBytes] = {};
    size_t v4_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    original, v4, sizeof(v4), v4_length),
                StateCodecStatus::Ok);
    uint8_t v3[kPersistentImageMaximumBytes] = {};
    size_t v3_length = 0;
    RL_CHECK(convertV4ImageToV3Fixture(
        v4, v4_length, v3, sizeof(v3), v3_length));
    RL_CHECK_EQ(v4_length, kPersistentV4FixtureBytes);
    RL_CHECK_EQ(v3_length, kPersistentV3FixtureBytes);

    PersistentState decoded = {};
    RL_CHECK_EQ(decodePersistentState(
                    v3, v3_length, decoded), StateCodecStatus::Ok);
    RL_CHECK_EQ(decoded.board_revision, original.board_revision);
    RL_CHECK(decoded.registrations[0].tombstone);
    RL_CHECK(!decoded.registrations[0].deleted);
    RL_CHECK(decoded.registrations[1].occupied);
    for (size_t index = 0;
         index < kPersistentLanOperationCacheCapacity; ++index) {
        RL_CHECK(!decoded.lan_operation_results[index].occupied);
    }

    MemoryBlobStore blobs;
    memcpy(blobs.images[0], v3, v3_length);
    blobs.lengths[0] = v3_length;
    AtomicPersistentStore store;
    PersistentState migrated = {};
    RL_CHECK_EQ(store.load(blobs, migrated), StateCodecStatus::Ok);
    RL_CHECK_EQ(store.commit(blobs, migrated), StateCodecStatus::Ok);
    RL_CHECK_EQ(readLe16(blobs.images[store.activeSlot()] + 4),
                kPersistentSchemaVersion);
    PersistentState reloaded = {};
    AtomicPersistentStore reader;
    RL_CHECK_EQ(reader.load(blobs, reloaded), StateCodecStatus::Ok);
    RL_CHECK(reloaded.registrations[0].tombstone);
    RL_CHECK(!reloaded.registrations[0].deleted);
    RL_CHECK_EQ(reloaded.board_revision, original.board_revision);
    return true;
}
