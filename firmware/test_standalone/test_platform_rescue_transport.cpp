#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include <deque>
#include <new>
#include <string>
#include <type_traits>
#include <vector>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/platform_rescue_transport.h"
#include "rangelink_production/rescue_discovery_scope.h"
#include "rangelink_production/role2_rescue_working_set.h"

using namespace rangelink::production;

#define CHECK(expression)                                                     \
    do {                                                                      \
        if (!(expression)) {                                                  \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,       \
                    __LINE__, #expression);                                   \
            return false;                                                     \
        }                                                                     \
    } while (false)

#define CHECK_EQ(left, right) CHECK((left) == (right))

namespace {

static_assert(!std::is_copy_constructible<ProductionRescueTransport>::value,
              "transport authority must not be copyable");
static_assert(!std::is_move_constructible<ProductionRescueTransport>::value,
              "transport authority must not be movable");
static_assert(sizeof(kRescueTransportTranscriptExporterLabel) !=
                  sizeof(kRescueTransportSessionExporterLabel),
              "TLS exporter labels must remain distinct");
static_assert(kRescueTransportProtocolVersion == 3,
              "external transport fixtures must remain proof-only wire v3");

void fill(uint8_t *bytes, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        bytes[index] = static_cast<uint8_t>(seed + index);
    }
}

bool allZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool containsSequence(
    const std::vector<uint8_t> &bytes,
    const uint8_t *needle,
    size_t needle_length
) {
    if (needle == nullptr || needle_length == 0 ||
        bytes.size() < needle_length) return false;
    for (size_t offset = 0;
         offset <= bytes.size() - needle_length; ++offset) {
        if (memcmp(bytes.data() + offset, needle, needle_length) == 0) {
            return true;
        }
    }
    return false;
}

struct alignas(max_align_t) TestRole2WorkingValue {
    uint8_t secret[32];

    explicit TestRole2WorkingValue(uint8_t seed = 0) : secret{} {
        if (seed != 0U) memset(secret, seed, sizeof(secret));
    }
};

struct TestRole2WorkingAllocator {
    alignas(TestRole2WorkingValue) uint8_t storage[
        sizeof(TestRole2WorkingValue) + alignof(TestRole2WorkingValue)];
    bool fail;
    bool misalign;
    size_t allocate_calls;
    size_t scrub_calls;
    size_t release_calls;
    bool released_zero;
    bool observe_initial_zero;
    bool first_scrub_saw_zero;
};

void *allocateTestRole2Working(void *context, size_t bytes) {
    TestRole2WorkingAllocator &allocator =
        *static_cast<TestRole2WorkingAllocator *>(context);
    ++allocator.allocate_calls;
    if (allocator.fail || bytes != sizeof(TestRole2WorkingValue)) {
        return nullptr;
    }
    memset(allocator.storage, 0xA5, sizeof(allocator.storage));
    return allocator.storage + (allocator.misalign ? 1U : 0U);
}

void scrubTestRole2Working(
    void *context, void *memory, size_t bytes
) {
    TestRole2WorkingAllocator &allocator =
        *static_cast<TestRole2WorkingAllocator *>(context);
    if (allocator.observe_initial_zero && allocator.scrub_calls == 0U) {
        allocator.first_scrub_saw_zero = allZero(
            static_cast<const uint8_t *>(memory), bytes);
    }
    ++allocator.scrub_calls;
    memset(memory, 0, bytes);
}

void releaseTestRole2Working(void *context, void *memory) {
    TestRole2WorkingAllocator &allocator =
        *static_cast<TestRole2WorkingAllocator *>(context);
    ++allocator.release_calls;
    allocator.released_zero = allZero(
        static_cast<const uint8_t *>(memory),
        sizeof(TestRole2WorkingValue));
}

using TestRole2WorkingOwner =
    Role2RescueWorkingSetOwner<TestRole2WorkingValue>;

TestRole2WorkingOwner::Operations testRole2WorkingOperations(
    TestRole2WorkingAllocator &allocator
) {
    return {
        &allocator,
        &allocateTestRole2Working,
        &scrubTestRole2Working,
        &releaseTestRole2Working,
    };
}

using TestRole2ObjectOwner =
    Role2InternalObjectOwner<TestRole2WorkingValue>;
using TestRole2InlineOwner =
    Role2InlineWorkingSetOwner<TestRole2WorkingValue>;

static_assert(!std::is_copy_constructible<TestRole2InlineOwner>::value,
              "inline working-set owner must not be copyable");
static_assert(!std::is_move_constructible<TestRole2InlineOwner>::value,
              "inline working-set owner must not be movable");

TestRole2ObjectOwner::Operations testRole2ObjectOperations(
    TestRole2WorkingAllocator &allocator
) {
    return {
        &allocator,
        &allocateTestRole2Working,
        &scrubTestRole2Working,
        &releaseTestRole2Working,
    };
}

bool testRole2InternalObjectAllocationFailureAndScrub() {
    {
        TestRole2WorkingAllocator allocator = {};
        allocator.fail = true;
        TestRole2ObjectOwner owner;
        CHECK(!owner.reserve(testRole2ObjectOperations(allocator), 0x4DU));
        CHECK(!owner.ready());
        CHECK(owner.get() == nullptr);
        CHECK_EQ(allocator.allocate_calls, 1U);
        CHECK_EQ(allocator.scrub_calls, 0U);
        CHECK_EQ(allocator.release_calls, 0U);
    }

    TestRole2WorkingAllocator allocator = {};
    {
        TestRole2ObjectOwner owner;
        CHECK(owner.reserve(testRole2ObjectOperations(allocator), 0x4DU));
        CHECK(owner.ready());
        CHECK(owner.get() != nullptr);
        CHECK_EQ(owner.get()->secret[0], 0x4D);
        CHECK(!owner.reserve(testRole2ObjectOperations(allocator), 0x77U));
        CHECK_EQ(allocator.allocate_calls, 1U);
        memset(owner.get()->secret, 0xC7, sizeof(owner.get()->secret));
    }
    CHECK_EQ(allocator.scrub_calls, 2U);
    CHECK_EQ(allocator.release_calls, 1U);
    CHECK(allocator.released_zero);
    return true;
}

bool testRole2WorkingSetAllocationExclusionAndScrub() {
    {
        TestRole2WorkingAllocator allocator = {};
        allocator.fail = true;
        TestRole2WorkingOwner owner;
        CHECK(!owner.reserve(testRole2WorkingOperations(allocator)));
        CHECK(!owner.ready());
        CHECK_EQ(allocator.allocate_calls, 1U);
        CHECK_EQ(allocator.scrub_calls, 0U);
        CHECK_EQ(allocator.release_calls, 0U);
        CHECK(!owner.tryAcquire().valid());
    }
    {
        TestRole2WorkingAllocator allocator = {};
        allocator.misalign = true;
        TestRole2WorkingOwner owner;
        CHECK(!owner.reserve(testRole2WorkingOperations(allocator)));
        CHECK(!owner.ready());
        CHECK_EQ(allocator.allocate_calls, 1U);
        CHECK_EQ(allocator.scrub_calls, 1U);
        CHECK_EQ(allocator.release_calls, 1U);
        CHECK(allocator.released_zero);
    }

    TestRole2WorkingAllocator allocator = {};
    {
        TestRole2WorkingOwner owner;
        CHECK(owner.reserve(testRole2WorkingOperations(allocator)));
        CHECK(owner.ready());
        CHECK(!owner.busy());
        CHECK(owner.overlaps(allocator.storage, 1U));
        CHECK(!owner.overlaps(
            allocator.storage + sizeof(TestRole2WorkingValue), 1U));
        CHECK(!owner.reserve(testRole2WorkingOperations(allocator)));
        CHECK_EQ(allocator.allocate_calls, 1U);
        CHECK_EQ(allocator.scrub_calls, 1U);

        {
            TestRole2WorkingOwner::Lease first = owner.tryAcquire();
            CHECK(first.valid());
            CHECK(owner.busy());
            memset(first->secret, 0x5A, sizeof(first->secret));
            CHECK(!owner.tryAcquire().valid());
            CHECK_EQ(allocator.allocate_calls, 1U);

            TestRole2WorkingOwner::Lease moved = std::move(first);
            CHECK(!first.valid());
            CHECK(moved.valid());
            CHECK_EQ(moved->secret[0], 0x5A);
        }
        CHECK(!owner.busy());
        CHECK_EQ(allocator.scrub_calls, 2U);
        CHECK(allZero(allocator.storage,
                      sizeof(TestRole2WorkingValue)));

        TestRole2WorkingOwner::Lease second = owner.tryAcquire();
        CHECK(second.valid());
        memset(second->secret, 0xC3, sizeof(second->secret));
        second.reset();
        CHECK(!owner.busy());
        CHECK_EQ(allocator.allocate_calls, 1U);
        CHECK_EQ(allocator.scrub_calls, 3U);
        CHECK(allZero(allocator.storage,
                      sizeof(TestRole2WorkingValue)));
    }
    CHECK_EQ(allocator.scrub_calls, 4U);
    CHECK_EQ(allocator.release_calls, 1U);
    CHECK(allocator.released_zero);
    return true;
}

bool testRole2InlineWorkingSetExclusionReconstructionAndScrub() {
    TestRole2WorkingAllocator allocator = {};
    allocator.observe_initial_zero = true;
    const TestRole2InlineOwner::Operations operations = {
        &allocator,
        &scrubTestRole2Working,
    };
    {
        alignas(TestRole2InlineOwner) uint8_t owner_storage[
            sizeof(TestRole2InlineOwner)];
        memset(owner_storage, 0xA5, sizeof(owner_storage));
        TestRole2InlineOwner *owner =
            new (static_cast<void *>(owner_storage)) TestRole2InlineOwner();
        CHECK(!owner->ready());
        CHECK(!owner->busy());
        CHECK(owner->initialize(operations));
        CHECK(allocator.first_scrub_saw_zero);
        CHECK(owner->ready());
        CHECK(!owner->busy());
        CHECK_EQ(allocator.allocate_calls, 0U);
        CHECK_EQ(allocator.scrub_calls, 1U);
        CHECK(!owner->initialize(operations));

        {
            TestRole2InlineOwner::Lease first = owner->tryAcquire();
            CHECK(first.valid());
            CHECK(owner->busy());
            memset(first->secret, 0xA7, sizeof(first->secret));
            CHECK(!owner->tryAcquire().valid());
            TestRole2InlineOwner::Lease moved = std::move(first);
            CHECK(!first.valid());
            CHECK(moved.valid());
            CHECK_EQ(moved->secret[0], 0xA7);
        }
        CHECK(!owner->busy());
        CHECK_EQ(allocator.scrub_calls, 2U);

        TestRole2InlineOwner::Lease reconstructed = owner->tryAcquire();
        CHECK(reconstructed.valid());
        CHECK(allZero(reconstructed->secret,
                      sizeof(reconstructed->secret)));
        memset(reconstructed->secret, 0x5C,
               sizeof(reconstructed->secret));
        reconstructed.reset();
        CHECK_EQ(allocator.scrub_calls, 3U);
        owner->~TestRole2InlineOwner();
    }
    CHECK_EQ(allocator.allocate_calls, 0U);
    CHECK_EQ(allocator.scrub_calls, 4U);
    CHECK_EQ(allocator.release_calls, 0U);
    return true;
}

struct ReservationNode {
    uint8_t secret[16];
    ReservationNode() : secret{} {}
};

struct ReservationFaultFixture {
    // BootGuard, service-start WS, authenticated-install WS, service graph,
    // transport pimpl, transport IO, OTA pimpl, OTA readback, store scratch.
    static constexpr size_t kOwnerCount = 9;
    alignas(ReservationNode) uint8_t slots[kOwnerCount][sizeof(ReservationNode)];
    size_t fail_at;
    size_t allocate_calls;
    size_t scrub_calls;
    size_t release_calls;
    size_t irreversible_effects;
};

void *allocateReservationNode(void *context, size_t bytes) {
    ReservationFaultFixture &fixture =
        *static_cast<ReservationFaultFixture *>(context);
    const size_t index = fixture.allocate_calls++;
    if (index == fixture.fail_at ||
        index >= ReservationFaultFixture::kOwnerCount ||
        bytes != sizeof(ReservationNode)) {
        return nullptr;
    }
    memset(fixture.slots[index], 0xD3, sizeof(fixture.slots[index]));
    return fixture.slots[index];
}

void scrubReservationNode(void *context, void *memory, size_t bytes) {
    ReservationFaultFixture &fixture =
        *static_cast<ReservationFaultFixture *>(context);
    ++fixture.scrub_calls;
    memset(memory, 0, bytes);
}

void releaseReservationNode(void *context, void *) {
    ReservationFaultFixture &fixture =
        *static_cast<ReservationFaultFixture *>(context);
    ++fixture.release_calls;
}

bool testRole2ReservationFailureAtEveryOwnerPreventsEffects() {
    using Owner = Role2InternalObjectOwner<ReservationNode>;
    for (size_t fail_at = 0;
         fail_at <= ReservationFaultFixture::kOwnerCount; ++fail_at) {
        ReservationFaultFixture fixture = {};
        fixture.fail_at = fail_at;
        {
            Owner owners[ReservationFaultFixture::kOwnerCount];
            const Owner::Operations operations = {
                &fixture,
                &allocateReservationNode,
                &scrubReservationNode,
                &releaseReservationNode,
            };
            bool all_ready = true;
            for (size_t index = 0;
                 index < ReservationFaultFixture::kOwnerCount; ++index) {
                if (!owners[index].reserve(operations)) {
                    all_ready = false;
                    break;
                }
            }
            // Models listener/TLS/ACK/radio/durable-write enablement: the
            // composition gate may cross it only after every INTERNAL owner
            // (migration, both migration WS, service, runtime, IO, OTA, read,
            // and persistent-store scratch) is ready.
            if (all_ready) ++fixture.irreversible_effects;
            CHECK_EQ(fixture.irreversible_effects,
                     fail_at == ReservationFaultFixture::kOwnerCount ? 1U
                                                                     : 0U);
            CHECK_EQ(fixture.allocate_calls,
                     fail_at == ReservationFaultFixture::kOwnerCount
                         ? ReservationFaultFixture::kOwnerCount
                         : fail_at + 1U);
        }
        const size_t successful =
            fail_at < ReservationFaultFixture::kOwnerCount
                ? fail_at : ReservationFaultFixture::kOwnerCount;
        CHECK_EQ(fixture.release_calls, successful);
        CHECK_EQ(fixture.scrub_calls, successful * 2U);
        for (size_t index = 0; index < successful; ++index) {
            CHECK(allZero(fixture.slots[index], sizeof(fixture.slots[index])));
        }
    }
    return true;
}

RescueOtaSessionBinding makeBinding() {
    RescueOtaSessionBinding binding = {};
    binding.authority_serial = UINT64_C(0x0102030405060708);
    binding.board_epoch = 11;
    binding.boot_session_nonce = 12;
    binding.credential_epoch = 13;
    binding.credential_generation = 14;
    binding.credential_key_id = 15;
    binding.maintenance_intent_generation = 16;
    binding.production_hardware_lockdown_complete = true;
    fill(binding.board_id, sizeof(binding.board_id), 0x10);
    fill(binding.product_ca_spki_digest,
         sizeof(binding.product_ca_spki_digest), 0x30);
    fill(binding.tls_uri_san_digest,
         sizeof(binding.tls_uri_san_digest), 0x50);
    fill(binding.controller_credential_id,
         sizeof(binding.controller_credential_id), 0x60);
    fill(binding.controller_token_verifier,
         sizeof(binding.controller_token_verifier), 0x90);
    fill(binding.frozen_state_root,
         sizeof(binding.frozen_state_root), 0xB0);
    const bool scoped = calculateRescueDiscoveryScopeHash(
        binding.board_id, binding.board_epoch, binding.credential_epoch,
        binding.credential_generation,
        binding.maintenance_intent_generation,
        binding.discovery_scope_hash);
    if (!scoped) {
        CryptoProvider::secureZero(&binding, sizeof(binding));
    }
    return binding;
}

RescueTransportPrerequisites makePrerequisites(
    const RescueOtaSessionBinding &binding
) {
    RescueTransportPrerequisites output = {};
    output.boot_mode = MigrationBootMode::V5Maintenance;
    output.stored_sta_profile_present = true;
    output.stored_sta_association_only = true;
    output.stored_sta_associated = true;
    output.provisioning_active = false;
    output.ap_active = false;
    output.rescue_tls_listener_enabled = true;
    output.rescue_discovery_enabled = true;
    output.durable_maintenance_receipt_accepted = true;
    output.active_normal_services = 0;
    output.expected_protocol_version = kRescueTransportProtocolVersion;
    output.maintenance_intent_generation =
        binding.maintenance_intent_generation;
    memcpy(output.expected_discovery_scope_hash,
           binding.discovery_scope_hash,
           sizeof(output.expected_discovery_scope_hash));
    return output;
}

struct FakeSession final : RescueTransportSessionPort {
    explicit FakeSession(std::vector<std::string> &events)
        : audit(events), state_value(RescueOtaSessionState::Listening),
          hint{}, binding{}, active_client(0), active_peer(0), last_now(0),
          deadline(0), time_seen(false), install_admission_ready(true),
          next_open(RescueOtaSessionStatus::Ok), open_count(0),
          tls_count(0), authenticate_count(0), receive_count(0),
          authenticated_context_count(0),
          verify_count(0), begin_count(0), complete_count(0),
          disconnect_count(0), abort_count(0), shutdown_count(0),
          prepare_restart_count(0), chunk_count(0), finish_count(0),
          expected_sequence(0), application_input(), active_challenge{} {}

    std::vector<std::string> &audit;
    RescueOtaSessionState state_value;
    RescueOtaDiscoveryHint hint;
    RescueOtaSessionBinding binding;
    uint64_t active_client;
    uint32_t active_peer;
    uint64_t last_now;
    uint64_t deadline;
    bool time_seen;
    bool install_admission_ready;
    RescueOtaSessionStatus next_open;
    int open_count;
    int tls_count;
    int authenticate_count;
    int receive_count;
    int authenticated_context_count;
    int verify_count;
    int begin_count;
    int complete_count;
    int disconnect_count;
    int abort_count;
    int shutdown_count;
    int prepare_restart_count;
    int chunk_count;
    int finish_count;
    uint32_t expected_sequence;
    std::vector<uint8_t> application_input;
    RescueOtaChallengeProofContext active_challenge;

    RescueOtaSessionStatus observe(uint64_t now_ms) {
        if (time_seen && now_ms < last_now) {
            if (state_value == RescueOtaSessionState::Streaming) {
                ++abort_count;
            }
            state_value = RescueOtaSessionState::Faulted;
            return RescueOtaSessionStatus::ClockRegressed;
        }
        time_seen = true;
        last_now = now_ms;
        if (deadline != 0 && now_ms >= deadline) {
            if (state_value == RescueOtaSessionState::Streaming) {
                ++abort_count;
                state_value = RescueOtaSessionState::Faulted;
            } else if (state_value != RescueOtaSessionState::Completed) {
                state_value = RescueOtaSessionState::Listening;
                active_client = 0;
                active_peer = 0;
            }
            return RescueOtaSessionStatus::DeadlineExceeded;
        }
        return RescueOtaSessionStatus::Ok;
    }

    RescueOtaSessionStatus openClient(
        uint64_t client_id, uint32_t peer_ipv4, uint64_t now_ms
    ) override {
        ++open_count;
        const RescueOtaSessionStatus time = observe(now_ms);
        if (time != RescueOtaSessionStatus::Ok) return time;
        if (next_open != RescueOtaSessionStatus::Ok) {
            const RescueOtaSessionStatus result = next_open;
            next_open = RescueOtaSessionStatus::Ok;
            return result;
        }
        if (state_value != RescueOtaSessionState::Listening ||
            active_client != 0) {
            return RescueOtaSessionStatus::Busy;
        }
        active_client = client_id;
        active_peer = peer_ipv4;
        state_value = RescueOtaSessionState::TlsHandshake;
        return RescueOtaSessionStatus::Ok;
    }

    RescueOtaSessionStatus acceptTlsChannel(
        const RescueOtaTlsChannelObservation &channel,
        uint64_t now_ms,
        RescueOtaChallenge &challenge,
        RescueOtaChallengeProofContext &proof_context
    ) override {
        ++tls_count;
        const RescueOtaSessionStatus time = observe(now_ms);
        if (time != RescueOtaSessionStatus::Ok) return time;
        if (state_value != RescueOtaSessionState::TlsHandshake ||
            channel.client_id != active_client ||
            channel.resolved_peer_ipv4 != active_peer) {
            return RescueOtaSessionStatus::AuthenticationRejected;
        }
        challenge.client_id = active_client;
        challenge.issued_at_ms = now_ms;
        challenge.expires_at_ms = now_ms + 100;
        fill(challenge.nonce, sizeof(challenge.nonce), 0x70);
        if (!makeRescueOtaChallengeProofContext(
                binding, channel, challenge, proof_context)) {
            CryptoProvider::secureZero(&proof_context,
                                       sizeof(proof_context));
            return RescueOtaSessionStatus::AuthenticationRejected;
        }
        active_challenge = proof_context;
        state_value = RescueOtaSessionState::AwaitingAuthentication;
        return RescueOtaSessionStatus::Ok;
    }

    RescueOtaSessionStatus authenticate(
        const RescueOtaChallengeResponse &response,
        uint64_t now_ms
    ) override {
        ++authenticate_count;
        const RescueOtaSessionStatus time = observe(now_ms);
        if (time != RescueOtaSessionStatus::Ok) return time;
        uint8_t expected[32] = {};
        const bool proof_valid = calculateRescueOtaChallengeProof(
                active_challenge, binding.controller_token_verifier,
                expected) &&
            CryptoProvider::constantTimeEqual(
                expected, response.proof, sizeof(expected));
        CryptoProvider::secureZero(expected, sizeof(expected));
        if (state_value != RescueOtaSessionState::AwaitingAuthentication ||
            response.client_id != active_client || !proof_valid) {
            return RescueOtaSessionStatus::AuthenticationRejected;
        }
        state_value = RescueOtaSessionState::AwaitingManifest;
        return RescueOtaSessionStatus::Ok;
    }

    RescueOtaSessionStatus receiveBytes(
        uint64_t client_id,
        const uint8_t *bytes,
        size_t length,
        uint64_t now_ms
    ) override {
        ++receive_count;
        const RescueOtaSessionStatus time = observe(now_ms);
        if (time != RescueOtaSessionStatus::Ok) return time;
        if (client_id != active_client || bytes == nullptr || length == 0) {
            state_value = RescueOtaSessionState::Faulted;
            return RescueOtaSessionStatus::ProtocolFault;
        }
        application_input.insert(
            application_input.end(), bytes, bytes + length);
        while (application_input.size() >=
               kRescueOtaSessionFrameHeaderBytes) {
            const uint8_t *header = application_input.data();
            const uint16_t payload_length = readBe16(header + 12);
            const size_t frame_length =
                kRescueOtaSessionFrameHeaderBytes + payload_length;
            const bool header_valid =
                memcmp(header, "R2OT", 4) == 0 &&
                header[4] == kRescueOtaSessionProtocolVersion &&
                header[6] == 0 && header[7] == 0 &&
                readBe32(header + 8) == expected_sequence &&
                readBe16(header + 14) == 0;
            if (!header_valid ||
                payload_length >
                    kRescueOtaSessionMaximumFramePayloadBytes) {
                state_value = RescueOtaSessionState::Faulted;
                return RescueOtaSessionStatus::ProtocolFault;
            }
            if (application_input.size() < frame_length) break;
            const RescueOtaSessionFrameType type =
                static_cast<RescueOtaSessionFrameType>(header[5]);
            const bool manifest =
                type == RescueOtaSessionFrameType::Manifest &&
                state_value == RescueOtaSessionState::AwaitingManifest &&
                payload_length == kOtaManifestV2Bytes;
            const bool chunk =
                type == RescueOtaSessionFrameType::ImageChunk &&
                state_value == RescueOtaSessionState::Streaming &&
                payload_length != 0;
            const bool finish =
                type == RescueOtaSessionFrameType::Finish &&
                state_value == RescueOtaSessionState::Streaming &&
                payload_length == 0 &&
                application_input.size() == frame_length;
            if (!manifest && !chunk && !finish) {
                if (state_value == RescueOtaSessionState::Streaming) {
                    ++abort_count;
                }
                state_value = RescueOtaSessionState::Faulted;
                return RescueOtaSessionStatus::ProtocolFault;
            }
            if (manifest) {
                state_value =
                    RescueOtaSessionState::AwaitingManifestAuthorization;
            } else if (chunk) {
                ++chunk_count;
            } else {
                ++finish_count;
                state_value =
                    RescueOtaSessionState::AwaitingTerminalEvidence;
            }
            ++expected_sequence;
            application_input.erase(
                application_input.begin(),
                application_input.begin() + frame_length);
        }
        return RescueOtaSessionStatus::Ok;
    }

    RescueOtaSessionStatus advance(
        uint64_t client_id,
        const RescueTransportAuthenticatedInstallContext &context,
        uint64_t now_ms
    ) override {
        const RescueOtaSessionStatus time = observe(now_ms);
        if (time != RescueOtaSessionStatus::Ok) return time;
        if (client_id != active_client) {
            return RescueOtaSessionStatus::WrongClient;
        }
        uint8_t expected_board_id[16] = {};
        uint8_t expected_product_ca[32] = {};
        uint8_t expected_uri_san[32] = {};
        uint8_t expected_transcript[32] = {};
        uint8_t expected_session_nonce[32] = {};
        uint8_t expected_challenge[32] = {};
        uint8_t challenge_nonce[32] = {};
        fill(expected_board_id, sizeof(expected_board_id), 0x10);
        fill(expected_product_ca, sizeof(expected_product_ca), 0x30);
        fill(expected_uri_san, sizeof(expected_uri_san), 0x50);
        fill(expected_transcript, sizeof(expected_transcript), 0x80);
        fill(expected_session_nonce, sizeof(expected_session_nonce), 0xA0);
        fill(challenge_nonce, sizeof(challenge_nonce), 0x70);
        const ByteSpan challenge_part = {
            challenge_nonce, sizeof(challenge_nonce)};
        const bool digest_ready = CryptoProvider::sha256(
            &challenge_part, 1, expected_challenge) == CryptoStatus::Ok;
        const bool context_valid = digest_ready &&
            context.client_id == active_client &&
            context.resolved_peer_ipv4 == active_peer &&
            context.pre_tls_binding.authority_serial ==
                UINT64_C(0x0102030405060708) &&
            context.pre_tls_binding.board_epoch == 11 &&
            context.pre_tls_binding.boot_session_nonce == 12 &&
            context.pre_tls_binding.credential_epoch == 13 &&
            context.pre_tls_binding.credential_generation == 14 &&
            context.pre_tls_binding.credential_key_id == 15 &&
            context.pre_tls_binding.maintenance_intent_generation == 16 &&
            memcmp(context.pre_tls_binding.board_id,
                   expected_board_id, sizeof(expected_board_id)) == 0 &&
            memcmp(context.pre_tls_binding.discovery_scope_hash,
                   hint.board_scope_hash,
                   sizeof(hint.board_scope_hash)) == 0 &&
            memcmp(context.pre_tls_binding.product_ca_spki_digest,
                   expected_product_ca,
                   sizeof(expected_product_ca)) == 0 &&
            memcmp(context.pre_tls_binding.tls_uri_san_digest,
                   expected_uri_san, sizeof(expected_uri_san)) == 0 &&
            memcmp(context.tls_transcript_sha256,
                   expected_transcript, sizeof(expected_transcript)) == 0 &&
            memcmp(context.tls_session_nonce,
                   expected_session_nonce,
                   sizeof(expected_session_nonce)) == 0 &&
            memcmp(context.challenge_sha256,
                   expected_challenge,
                   sizeof(expected_challenge)) == 0;
        CryptoProvider::secureZero(expected_board_id,
                                   sizeof(expected_board_id));
        CryptoProvider::secureZero(expected_product_ca,
                                   sizeof(expected_product_ca));
        CryptoProvider::secureZero(expected_uri_san,
                                   sizeof(expected_uri_san));
        CryptoProvider::secureZero(expected_transcript,
                                   sizeof(expected_transcript));
        CryptoProvider::secureZero(expected_session_nonce,
                                   sizeof(expected_session_nonce));
        CryptoProvider::secureZero(expected_challenge,
                                   sizeof(expected_challenge));
        CryptoProvider::secureZero(challenge_nonce,
                                   sizeof(challenge_nonce));
        if (!context_valid) {
            state_value = RescueOtaSessionState::Faulted;
            return RescueOtaSessionStatus::AdmissionRejected;
        }
        ++authenticated_context_count;
        if (state_value ==
            RescueOtaSessionState::AwaitingManifestAuthorization) {
            ++verify_count;
            if (!install_admission_ready) {
                state_value = RescueOtaSessionState::Faulted;
                return RescueOtaSessionStatus::AdmissionRejected;
            }
            install_admission_ready = false;
            ++begin_count;
            state_value = RescueOtaSessionState::Streaming;
        }
        if (state_value ==
            RescueOtaSessionState::AwaitingTerminalEvidence) {
            ++complete_count;
            state_value = RescueOtaSessionState::Completed;
            return RescueOtaSessionStatus::Completed;
        }
        return RescueOtaSessionStatus::Ok;
    }

    RescueOtaSessionStatus disconnect(
        uint64_t client_id,
        RescueOtaDisconnectReason,
        uint64_t now_ms
    ) override {
        ++disconnect_count;
        const RescueOtaSessionStatus time = observe(now_ms);
        if (time != RescueOtaSessionStatus::Ok) return time;
        if (client_id != active_client) {
            return RescueOtaSessionStatus::WrongClient;
        }
        if (state_value == RescueOtaSessionState::Streaming) {
            ++abort_count;
            state_value = RescueOtaSessionState::Faulted;
        } else {
            state_value = RescueOtaSessionState::Listening;
        }
        active_client = 0;
        active_peer = 0;
        expected_sequence = 0;
        application_input.clear();
        return RescueOtaSessionStatus::Disconnected;
    }

    RescueOtaSessionStatus tick(uint64_t now_ms) override {
        if (state_value == RescueOtaSessionState::Completed) {
            return RescueOtaSessionStatus::AlreadyTerminal;
        }
        return observe(now_ms);
    }

    RescueOtaSessionStatus discoveryHint(
        RescueOtaDiscoveryHint &output
    ) const override {
        output = hint;
        return state_value == RescueOtaSessionState::Listening
            ? RescueOtaSessionStatus::Ok
            : RescueOtaSessionStatus::NotAvailable;
    }

    RescueOtaSessionState state() const override { return state_value; }

    bool prepareRestart() override {
        audit.push_back("prepareRestart");
        ++prepare_restart_count;
        if (state_value != RescueOtaSessionState::Completed) return false;
        state_value = RescueOtaSessionState::Disabled;
        active_client = 0;
        active_peer = 0;
        return true;
    }

    void shutdown() override {
        ++shutdown_count;
        if (state_value == RescueOtaSessionState::Streaming) ++abort_count;
        state_value = RescueOtaSessionState::Disabled;
        active_client = 0;
        active_peer = 0;
        expected_sequence = 0;
        application_input.clear();
        CryptoProvider::secureZero(&active_challenge,
                                   sizeof(active_challenge));
    }
};

struct FakeRuntime final : RescueTransportRuntimeOps {
    explicit FakeRuntime(std::vector<std::string> &events)
        : audit(events), prepare_ok(true), listener_ok(true),
          discovery_ok(true), restart_ok(true), identity_ready(false),
          listener_started(false), discovery_started(false),
          client_open(false), restart_count(0), close_count(0),
          service(), port(0), published_hint{}, write_results(),
          finish_results(), frames() {}

    std::vector<std::string> &audit;
    bool prepare_ok;
    bool listener_ok;
    bool discovery_ok;
    bool restart_ok;
    bool identity_ready;
    bool listener_started;
    bool discovery_started;
    bool client_open;
    int restart_count;
    int close_count;
    std::string service;
    uint16_t port;
    RescueOtaDiscoveryHint published_hint;
    std::deque<ssize_t> write_results;
    std::deque<ssize_t> finish_results;
    std::vector<std::vector<uint8_t>> frames;

    bool prepareIdentity(
        const RescueOtaSessionBinding &binding
    ) override {
        RescueTransportExporterBinding narrow = {};
        const bool valid = makeRescueTransportExporterBinding(
            binding, narrow);
        CryptoProvider::secureZero(&narrow, sizeof(narrow));
        identity_ready = prepare_ok && valid;
        if (identity_ready) audit.push_back("prepareIdentity");
        return identity_ready;
    }

    void clearIdentity() override {
        if (identity_ready) audit.push_back("clearIdentity");
        identity_ready = false;
    }

    bool startListener(uint16_t requested_port) override {
        if (!listener_ok) return false;
        port = requested_port;
        listener_started = true;
        audit.push_back("startListener");
        return true;
    }

    bool publishDiscovery(
        const char *type,
        uint16_t requested_port,
        const RescueOtaDiscoveryHint &hint
    ) override {
        if (!discovery_ok || type == nullptr) return false;
        service = type;
        port = requested_port;
        published_hint = hint;
        discovery_started = true;
        audit.push_back("publishDiscovery");
        return true;
    }

    void stopDiscovery() override {
        if (discovery_started) audit.push_back("stopDiscovery");
        discovery_started = false;
    }

    void stopListener() override {
        if (listener_started) audit.push_back("stopListener");
        listener_started = false;
    }

    void closeClient() override {
        if (client_open) {
            audit.push_back("closeClient");
            ++close_count;
        }
        client_open = false;
    }

    ssize_t writeClient(const uint8_t *bytes, size_t length) override {
        client_open = true;
        frames.emplace_back(bytes, bytes + length);
        const bool completed = length == kRescueTransportCompletedFrameBytes &&
            length >= 4 && memcmp(bytes, "RLCO", 4) == 0;
        audit.push_back(completed ? "writeCompleted" : "writeChallenge");
        if (write_results.empty()) return static_cast<ssize_t>(length);
        const ssize_t result = write_results.front();
        write_results.pop_front();
        return result;
    }

    ssize_t finishClientResponse() override {
        audit.push_back("finishClientResponse");
        if (finish_results.empty()) return 1;
        const ssize_t result = finish_results.front();
        finish_results.pop_front();
        return result;
    }

    bool restart() override {
        audit.push_back("restart");
        ++restart_count;
        return restart_ok;
    }
};

struct Fixture {
    std::vector<std::string> audit;
    FakeSession session;
    FakeRuntime runtime;
    RescueOtaSessionBinding binding;
    RescueTransportPrerequisites prerequisites;
    RescueTransportConfig config;
    ProductionRescueTransport transport;

    Fixture()
        : audit(), session(audit), runtime(audit), binding(makeBinding()),
          prerequisites(makePrerequisites(binding)),
          config(RescueTransportConfig::secureDefaults()),
          transport(session, runtime) {
        session.binding = binding;
        session.hint.protocol_version = kRescueTransportProtocolVersion;
        session.hint.maintenance_intent_generation =
            binding.maintenance_intent_generation;
        memcpy(session.hint.board_scope_hash,
               binding.discovery_scope_hash,
               sizeof(session.hint.board_scope_hash));
    }

    bool begin(uint64_t now_ms = 100) {
        return transport.begin(
            prerequisites, binding, config, now_ms) ==
            RescueTransportStatus::Ok;
    }
};

RescueOtaTlsChannelObservation makeChannel(
    uint64_t client_id, uint32_t peer_ipv4
) {
    RescueOtaTlsChannelObservation output = {};
    output.client_id = client_id;
    output.resolved_peer_ipv4 = peer_ipv4;
    output.chain_status =
        RescueOtaTlsChainStatus::ValidatedToConfiguredProductCa;
    output.uri_san_count = 1;
    fill(output.tls_board_id, sizeof(output.tls_board_id), 0x10);
    fill(output.product_ca_spki_digest,
         sizeof(output.product_ca_spki_digest), 0x30);
    fill(output.tls_uri_san_digest,
         sizeof(output.tls_uri_san_digest), 0x50);
    fill(output.tls_transcript_digest,
         sizeof(output.tls_transcript_digest), 0x80);
    fill(output.tls_session_nonce,
         sizeof(output.tls_session_nonce), 0xA0);
    return output;
}

bool makeAuthenticationFrameFromContext(
    const RescueTransportChallengeFrame &challenge,
    uint64_t client_id,
    uint8_t output[kRescueTransportAuthenticationFrameBytes]
) {
    memset(output, 0, kRescueTransportAuthenticationFrameBytes);
    uint8_t proof_key[32] = {};
    fill(proof_key, sizeof(proof_key), 0x90);
    uint8_t proof[32] = {};
    const bool ready = calculateRescueTransportAuthenticationProof(
        challenge, proof_key, proof);
    if (!ready) {
        CryptoProvider::secureZero(proof_key, sizeof(proof_key));
        CryptoProvider::secureZero(proof, sizeof(proof));
        return false;
    }
    memcpy(output, "RLRA", 4);
    output[4] = kRescueTransportProtocolVersion;
    output[5] = 2;
    writeBe64(output + 8, client_id);
    memcpy(output + 16, proof, sizeof(proof));
    CryptoProvider::secureZero(proof_key, sizeof(proof_key));
    CryptoProvider::secureZero(proof, sizeof(proof));
    return true;
}

bool makeAuthenticationFrame(
    const std::vector<uint8_t> &challenge_wire,
    uint64_t client_id,
    uint8_t output[kRescueTransportAuthenticationFrameBytes]
) {
    RescueTransportChallengeFrame challenge = {};
    const bool ready = decodeRescueTransportChallengeFrame(
            challenge_wire.data(), challenge_wire.size(), challenge) &&
        challenge.client_id == client_id &&
        makeAuthenticationFrameFromContext(
            challenge, client_id, output);
    CryptoProvider::secureZero(&challenge, sizeof(challenge));
    return ready;
}

std::vector<uint8_t> makeSessionFrame(
    RescueOtaSessionFrameType type,
    uint32_t sequence,
    size_t payload_length,
    uint8_t payload_seed = 0
) {
    std::vector<uint8_t> output(
        kRescueOtaSessionFrameHeaderBytes + payload_length, 0);
    memcpy(output.data(), "R2OT", 4);
    output[4] = kRescueOtaSessionProtocolVersion;
    output[5] = static_cast<uint8_t>(type);
    writeBe32(output.data() + 8, sequence);
    writeBe16(output.data() + 12,
              static_cast<uint16_t>(payload_length));
    for (size_t index = 0; index < payload_length; ++index) {
        output[kRescueOtaSessionFrameHeaderBytes + index] =
            static_cast<uint8_t>(payload_seed + index);
    }
    return output;
}

std::vector<uint8_t> makeApplicationSequence(size_t chunk_length = 1) {
    std::vector<uint8_t> output = makeSessionFrame(
        RescueOtaSessionFrameType::Manifest, 0, kOtaManifestV2Bytes, 0x20);
    const std::vector<uint8_t> chunk = makeSessionFrame(
        RescueOtaSessionFrameType::ImageChunk, 1, chunk_length, 0x40);
    const std::vector<uint8_t> finish = makeSessionFrame(
        RescueOtaSessionFrameType::Finish, 2, 0);
    output.insert(output.end(), chunk.begin(), chunk.end());
    output.insert(output.end(), finish.begin(), finish.end());
    return output;
}

bool connectAndAuthenticate(
    Fixture &fixture,
    uint64_t client_id = UINT64_C(0x1112131415161718),
    uint32_t peer = UINT32_C(0xC0A80102)
) {
    CHECK_EQ(fixture.transport.acceptClient(client_id, peer, 101),
             RescueTransportStatus::Ok);
    RescueOtaTlsChannelObservation channel = makeChannel(client_id, peer);
    CHECK_EQ(fixture.transport.tlsReady(channel, 102),
             RescueTransportStatus::Ok);
    uint8_t authentication[kRescueTransportAuthenticationFrameBytes] = {};
    CHECK(!fixture.runtime.frames.empty());
    CHECK(makeAuthenticationFrame(
        fixture.runtime.frames.back(), client_id, authentication));
    CHECK_EQ(fixture.transport.receiveAuthenticationBytes(
                 authentication, sizeof(authentication), 103),
             RescueTransportStatus::Ok);
    CryptoProvider::secureZero(authentication, sizeof(authentication));
    return true;
}

RescueTransportStatus finishSuccessfulApplication(Fixture &fixture) {
    const std::vector<uint8_t> manifest = makeSessionFrame(
        RescueOtaSessionFrameType::Manifest, 0, kOtaManifestV2Bytes, 0x20);
    const std::vector<uint8_t> chunk = makeSessionFrame(
        RescueOtaSessionFrameType::ImageChunk, 1, 1, 0x40);
    const std::vector<uint8_t> finish = makeSessionFrame(
        RescueOtaSessionFrameType::Finish, 2, 0);
    if (fixture.transport.receiveApplicationBytes(
            manifest.data(), manifest.size(), 104) !=
            RescueTransportStatus::Ok) {
        return RescueTransportStatus::SessionRejected;
    }
    if (fixture.transport.receiveApplicationBytes(
            chunk.data(), chunk.size(), 105) !=
            RescueTransportStatus::Ok) {
        return RescueTransportStatus::SessionRejected;
    }
    return fixture.transport.receiveApplicationBytes(
        finish.data(), finish.size(), 106);
}

bool testDiscoveryScopeAndExporterKnownAnswers() {
    RescueOtaSessionBinding binding = makeBinding();
    static const uint8_t expected_scope[32] = {
        0x61, 0x82, 0x47, 0xd1, 0x49, 0xf4, 0xbd, 0xd8,
        0xbb, 0x97, 0x14, 0x41, 0x98, 0x12, 0x55, 0xb6,
        0xfd, 0xb4, 0x1f, 0x8e, 0x46, 0x09, 0x44, 0xb4,
        0xd9, 0x64, 0x60, 0xc8, 0xd5, 0xa2, 0xc6, 0xed,
    };
    CHECK(memcmp(binding.discovery_scope_hash, expected_scope, 32) == 0);

    RescueTransportExporterBinding narrow = {};
    CHECK(makeRescueTransportExporterBinding(binding, narrow));
    uint8_t transcript[32] = {};
    uint8_t session[32] = {};
    CHECK(deriveRescueTransportExporterContexts(
        narrow, UINT64_C(0x1122334455667788),
        UINT32_C(0xC0A80102), transcript, session));
    static const uint8_t expected_transcript[32] = {
        0x03, 0x1e, 0x8a, 0x40, 0xaa, 0x0a, 0xe5, 0xe6,
        0x84, 0x53, 0x92, 0xc3, 0x14, 0x11, 0x3e, 0x69,
        0x34, 0x98, 0x8e, 0xc4, 0x6a, 0x84, 0x99, 0x14,
        0x3e, 0x91, 0x0f, 0xe8, 0x6b, 0x9d, 0x6e, 0x4f,
    };
    static const uint8_t expected_session[32] = {
        0x59, 0x23, 0x4d, 0x1d, 0x60, 0x23, 0xf7, 0x10,
        0x0a, 0x70, 0xa0, 0xda, 0xe6, 0xc8, 0x29, 0x61,
        0x38, 0x65, 0x17, 0x8f, 0x6b, 0x8a, 0x59, 0x25,
        0x1e, 0x45, 0xdb, 0x66, 0x5f, 0xcf, 0x44, 0x90,
    };
    CHECK(memcmp(transcript, expected_transcript, 32) == 0);
    CHECK(memcmp(session, expected_session, 32) == 0);
    CHECK(memcmp(transcript, session, 32) != 0);

    // Protocol KAT: 192.168.1.2 is the host-order scalar 0xC0A80102 and is
    // serialized once as c0 a8 01 02. The ESP accept path uses ntohl().
    uint8_t encoded_peer[4] = {};
    const uint32_t socket_network_order = htonl(UINT32_C(0xC0A80102));
    const uint32_t canonical_peer = ntohl(socket_network_order);
    CHECK_EQ(canonical_peer, UINT32_C(0xC0A80102));
    writeBe32(encoded_peer, canonical_peer);
    static const uint8_t expected_peer[4] = {0xc0, 0xa8, 0x01, 0x02};
    CHECK(memcmp(encoded_peer, expected_peer, sizeof(expected_peer)) == 0);

    uint8_t rotated[32] = {};
    uint8_t other_board[16] = {};
    memcpy(other_board, binding.board_id, sizeof(other_board));
    other_board[0] ^= 0x01;
    CHECK(calculateRescueDiscoveryScopeHash(
        other_board, binding.board_epoch, binding.credential_epoch,
        binding.credential_generation,
        binding.maintenance_intent_generation, rotated));
    CHECK(memcmp(rotated, expected_scope, 32) != 0);
    CHECK(calculateRescueDiscoveryScopeHash(
        binding.board_id, binding.board_epoch, binding.credential_epoch,
        binding.credential_generation + 1,
        binding.maintenance_intent_generation, rotated));
    CHECK(memcmp(rotated, expected_scope, 32) != 0);
    memset(rotated, 0xA5, sizeof(rotated));
    CHECK(!calculateRescueDiscoveryScopeHash(
        binding.board_id, 0, binding.credential_epoch,
        binding.credential_generation,
        binding.maintenance_intent_generation, rotated));
    CHECK(allZero(rotated, sizeof(rotated)));
    CryptoProvider::secureZero(&binding, sizeof(binding));
    CryptoProvider::secureZero(&narrow, sizeof(narrow));
    CryptoProvider::secureZero(transcript, sizeof(transcript));
    CryptoProvider::secureZero(session, sizeof(session));
    return true;
}

bool testPrerequisitesAndExactDiscovery() {
    char version_txt[kRescueTransportProtocolVersionTxtBytes] = {};
    CHECK(formatRescueTransportProtocolVersionTxt(version_txt));
    CHECK_EQ(std::string(version_txt), std::string("3"));
    Fixture valid;
    CHECK(valid.begin());
    CHECK_EQ(valid.transport.state(), RescueTransportState::Listening);
    CHECK_EQ(valid.runtime.service,
             std::string(kRescueOtaDiscoveryServiceType));
    CHECK_EQ(valid.runtime.port, kRescueTransportPort);
    CHECK_EQ(valid.runtime.published_hint.protocol_version,
             kRescueTransportProtocolVersion);
    CHECK(memcmp(valid.runtime.published_hint.board_scope_hash,
                 valid.binding.discovery_scope_hash, 32) == 0);

    Fixture wrong_mode;
    wrong_mode.prerequisites.boot_mode = MigrationBootMode::V5Active;
    CHECK_EQ(wrong_mode.transport.begin(
                 wrong_mode.prerequisites, wrong_mode.binding,
                 wrong_mode.config, 100),
             RescueTransportStatus::PrerequisiteRejected);
    CHECK_EQ(wrong_mode.runtime.restart_count, 0);

    Fixture normal_service;
    normal_service.prerequisites.active_normal_services =
        RescueNormalServiceLan;
    CHECK_EQ(normal_service.transport.begin(
                 normal_service.prerequisites, normal_service.binding,
                 normal_service.config, 100),
             RescueTransportStatus::PrerequisiteRejected);

    Fixture wrong_scope;
    wrong_scope.prerequisites.expected_discovery_scope_hash[0] ^= 0x80;
    CHECK_EQ(wrong_scope.transport.begin(
                 wrong_scope.prerequisites, wrong_scope.binding,
                 wrong_scope.config, 100),
             RescueTransportStatus::PrerequisiteRejected);

    Fixture ap_active;
    ap_active.prerequisites.ap_active = true;
    CHECK_EQ(ap_active.transport.begin(
                 ap_active.prerequisites, ap_active.binding,
                 ap_active.config, 100),
             RescueTransportStatus::PrerequisiteRejected);

    Fixture no_durable_receipt;
    no_durable_receipt.prerequisites
        .durable_maintenance_receipt_accepted = false;
    CHECK_EQ(no_durable_receipt.transport.begin(
                 no_durable_receipt.prerequisites,
                 no_durable_receipt.binding,
                 no_durable_receipt.config, 100),
             RescueTransportStatus::PrerequisiteRejected);
    return true;
}

bool testOneClientRateLimitAndRecoverableDisconnect() {
    Fixture fixture;
    CHECK(fixture.begin());
    CHECK_EQ(fixture.transport.acceptClient(7, 0x0A000001, 101),
             RescueTransportStatus::Ok);
    CHECK_EQ(fixture.transport.acceptClient(8, 0x0A000002, 102),
             RescueTransportStatus::Busy);
    CHECK_EQ(fixture.transport.disconnect(
                 RescueOtaDisconnectReason::PeerClosed, 103),
             RescueTransportStatus::Disconnected);
    CHECK_EQ(fixture.transport.state(), RescueTransportState::Listening);
    fixture.session.next_open = RescueOtaSessionStatus::RateLimited;
    CHECK_EQ(fixture.transport.acceptClient(9, 0x0A000001, 104),
             RescueTransportStatus::RateLimited);
    CHECK_EQ(fixture.runtime.restart_count, 0);
    CHECK(fixture.transport.transientBuffersClearForTesting());
    return true;
}

bool testAuthenticationFragmentationAndCleanup() {
    Fixture fixture;
    CHECK(fixture.begin());
    const uint64_t client = UINT64_C(0x1112131415161718);
    const uint32_t peer = UINT32_C(0xC0A80102);
    CHECK_EQ(fixture.transport.acceptClient(client, peer, 101),
             RescueTransportStatus::Ok);
    RescueOtaTlsChannelObservation channel = makeChannel(client, peer);
    CHECK_EQ(fixture.transport.tlsReady(channel, 102),
             RescueTransportStatus::Ok);
    uint8_t frame[kRescueTransportAuthenticationFrameBytes] = {};
    CHECK(makeAuthenticationFrame(
        fixture.runtime.frames.back(), client, frame));
    CHECK_EQ(fixture.transport.receiveAuthenticationBytes(
                 frame, 17, 103), RescueTransportStatus::NeedMore);
    CHECK_EQ(fixture.transport.authenticationBytesRemaining(), 31U);
    CHECK_EQ(fixture.transport.receiveAuthenticationBytes(
                 frame + 17,
                 kRescueTransportAuthenticationFrameBytes - 17U, 104),
             RescueTransportStatus::Ok);
    CHECK(fixture.transport.transientBuffersClearForTesting());
    CryptoProvider::secureZero(frame, sizeof(frame));

    Fixture overflow;
    CHECK(overflow.begin());
    CHECK_EQ(overflow.transport.acceptClient(client, peer, 101),
             RescueTransportStatus::Ok);
    channel = makeChannel(client, peer);
    CHECK_EQ(overflow.transport.tlsReady(channel, 102),
             RescueTransportStatus::Ok);
    uint8_t too_large[kRescueTransportAuthenticationFrameBytes + 1U] = {};
    memset(too_large, 0xA5, sizeof(too_large));
    CHECK_EQ(overflow.transport.receiveAuthenticationBytes(
                 too_large, sizeof(too_large), 103),
             RescueTransportStatus::ProtocolFault);
    CHECK_EQ(overflow.transport.state(), RescueTransportState::Listening);
    CHECK(overflow.transport.transientBuffersClearForTesting());

    Fixture malformed;
    CHECK(malformed.begin());
    CHECK_EQ(malformed.transport.acceptClient(client, peer, 101),
             RescueTransportStatus::Ok);
    channel = makeChannel(client, peer);
    CHECK_EQ(malformed.transport.tlsReady(channel, 102),
             RescueTransportStatus::Ok);
    CHECK(makeAuthenticationFrame(
        malformed.runtime.frames.back(), client, frame));
    frame[6] = 1;
    CHECK_EQ(malformed.transport.receiveAuthenticationBytes(
                 frame, sizeof(frame), 103),
             RescueTransportStatus::ProtocolFault);
    CHECK(malformed.transport.transientBuffersClearForTesting());
    CryptoProvider::secureZero(frame, sizeof(frame));
    CryptoProvider::secureZero(too_large, sizeof(too_large));
    return true;
}

bool testTlsBindingAndAuthenticatedInstallContext() {
    const uint64_t client = UINT64_C(0x1112131415161718);
    const uint32_t peer = UINT32_C(0xC0A80102);

    Fixture wrong_board;
    CHECK(wrong_board.begin());
    CHECK_EQ(wrong_board.transport.acceptClient(client, peer, 101),
             RescueTransportStatus::Ok);
    RescueOtaTlsChannelObservation channel = makeChannel(client, peer);
    channel.tls_board_id[0] ^= 0x80;
    CHECK_EQ(wrong_board.transport.tlsReady(channel, 102),
             RescueTransportStatus::TlsRejected);
    CHECK_EQ(wrong_board.session.tls_count, 0);
    CHECK_EQ(wrong_board.runtime.restart_count, 0);
    CHECK(wrong_board.transport.transientBuffersClearForTesting());

    Fixture reused_exporter;
    CHECK(reused_exporter.begin());
    CHECK_EQ(reused_exporter.transport.acceptClient(client, peer, 101),
             RescueTransportStatus::Ok);
    channel = makeChannel(client, peer);
    memcpy(channel.tls_session_nonce, channel.tls_transcript_digest,
           sizeof(channel.tls_session_nonce));
    CHECK_EQ(reused_exporter.transport.tlsReady(channel, 102),
             RescueTransportStatus::TlsRejected);
    CHECK_EQ(reused_exporter.session.tls_count, 0);
    CHECK_EQ(reused_exporter.runtime.restart_count, 0);
    CHECK(reused_exporter.transport.transientBuffersClearForTesting());

    Fixture exact;
    CHECK(exact.begin());
    CHECK(connectAndAuthenticate(exact, client, peer));
    const std::vector<uint8_t> manifest = makeSessionFrame(
        RescueOtaSessionFrameType::Manifest, 0, kOtaManifestV2Bytes, 0x20);
    CHECK_EQ(exact.transport.receiveApplicationBytes(
                 manifest.data(), manifest.size(), 104),
             RescueTransportStatus::Ok);
    CHECK_EQ(exact.session.authenticated_context_count, 1);
    exact.transport.shutdown();
    CHECK_EQ(exact.runtime.restart_count, 0);
    CHECK(exact.transport.transientBuffersClearForTesting());
    return true;
}

bool testReferenceClientLoopbackAndReplayMutationRejection() {
    const uint64_t client = UINT64_C(0x1112131415161718);
    const uint32_t peer = UINT32_C(0xC0A80102);
    Fixture exact;
    CHECK(exact.begin());
    CHECK_EQ(exact.transport.acceptClient(client, peer, 101),
             RescueTransportStatus::Ok);
    RescueOtaTlsChannelObservation channel = makeChannel(client, peer);
    CHECK_EQ(exact.transport.tlsReady(channel, 102),
             RescueTransportStatus::Ok);
    CHECK_EQ(exact.runtime.frames.size(), 1U);
    const std::vector<uint8_t> &wire = exact.runtime.frames.back();
    CHECK_EQ(wire.size(), kRescueTransportChallengeFrameBytes);
    CHECK_EQ(wire[4], kRescueTransportProtocolVersion);
    CHECK_EQ(readBe16(wire.data() + 6),
             kRescueTransportChallengeFrameBytes);
    RescueTransportChallengeFrame decoded = {};
    CHECK(decodeRescueTransportChallengeFrame(
        wire.data(), wire.size(), decoded));
    CHECK_EQ(decoded.client_id, client);
    CHECK_EQ(decoded.board_epoch, exact.binding.board_epoch);
    CHECK_EQ(decoded.boot_session_nonce,
             exact.binding.boot_session_nonce);
    CHECK_EQ(decoded.resolved_peer_ipv4, peer);
    static const uint8_t expected_proof_context[32] = {
        0x45, 0xb4, 0x11, 0xde, 0x71, 0x77, 0x97, 0x00,
        0xa6, 0xfb, 0xef, 0x4e, 0xf5, 0xba, 0x54, 0x92,
        0xb1, 0x6e, 0x53, 0x3e, 0x49, 0x6d, 0x6c, 0x79,
        0x80, 0xff, 0x00, 0xd8, 0x64, 0xe5, 0xe8, 0x95,
    };
    CHECK(memcmp(decoded.proof_context_sha256,
                 expected_proof_context, 32) == 0);
    uint8_t raw_transcript[32] = {};
    uint8_t raw_session[32] = {};
    fill(raw_transcript, sizeof(raw_transcript), 0x80);
    fill(raw_session, sizeof(raw_session), 0xA0);
    CHECK(!containsSequence(wire, raw_transcript,
                            sizeof(raw_transcript)));
    CHECK(!containsSequence(wire, raw_session, sizeof(raw_session)));

    uint8_t authentication[kRescueTransportAuthenticationFrameBytes] = {};
    CHECK(makeAuthenticationFrameFromContext(
        decoded, client, authentication));
    static const uint8_t expected_proof[32] = {
        0x84, 0xe1, 0x9b, 0xee, 0x0f, 0xc9, 0x81, 0x5e,
        0x7d, 0xa2, 0xd3, 0xd1, 0x69, 0x5a, 0x23, 0x25,
        0x75, 0x12, 0xbe, 0x6e, 0xa9, 0x78, 0x49, 0x41,
        0x2e, 0x95, 0x43, 0xc7, 0x3a, 0x9d, 0xe4, 0x74,
    };
    CHECK(memcmp(authentication + 16, expected_proof, 32) == 0);
    CHECK_EQ(exact.transport.receiveAuthenticationBytes(
                 authentication, 9, 103),
             RescueTransportStatus::NeedMore);
    CHECK_EQ(exact.transport.receiveAuthenticationBytes(
                 authentication + 9, 23, 104),
             RescueTransportStatus::NeedMore);
    CHECK_EQ(exact.transport.receiveAuthenticationBytes(
                 authentication + 32,
                 kRescueTransportAuthenticationFrameBytes - 32U, 105),
             RescueTransportStatus::Ok);
    CHECK_EQ(exact.session.authenticate_count, 1);
    exact.transport.shutdown();
    CHECK_EQ(exact.runtime.restart_count, 0);
    CHECK(exact.transport.transientBuffersClearForTesting());
    CryptoProvider::secureZero(authentication, sizeof(authentication));
    CryptoProvider::secureZero(&decoded, sizeof(decoded));
    CryptoProvider::secureZero(raw_transcript, sizeof(raw_transcript));
    CryptoProvider::secureZero(raw_session, sizeof(raw_session));

    for (uint8_t mutation = 0; mutation < 5; ++mutation) {
        Fixture relayed;
        CHECK(relayed.begin());
        CHECK_EQ(relayed.transport.acceptClient(client, peer, 101),
                 RescueTransportStatus::Ok);
        channel = makeChannel(client, peer);
        CHECK_EQ(relayed.transport.tlsReady(channel, 102),
                 RescueTransportStatus::Ok);
        RescueTransportChallengeFrame changed = {};
        CHECK(decodeRescueTransportChallengeFrame(
            relayed.runtime.frames.back().data(),
            relayed.runtime.frames.back().size(), changed));
        switch (mutation) {
            case 0:
                ++changed.board_epoch;
                break;
            case 1:
                ++changed.boot_session_nonce;
                break;
            case 2:
                changed.proof_context_sha256[0] ^= 0x80;
                break;
            case 3:
                changed.resolved_peer_ipv4 ^= UINT32_C(0x00000001);
                break;
            default:
                ++changed.client_id;
                break;
        }
        CHECK(makeAuthenticationFrameFromContext(
            changed, client, authentication));
        CHECK_EQ(relayed.transport.receiveAuthenticationBytes(
                     authentication, sizeof(authentication), 103),
                 RescueTransportStatus::AuthenticationRejected);
        // RLRA-v3 carries no key for the framing layer to recompute with.
        // The protected session authenticator is therefore the sole proof
        // verifier and must receive, then reject, the tampered response.
        CHECK_EQ(relayed.session.authenticate_count, 1);
        CHECK_EQ(relayed.runtime.restart_count, 0);
        CHECK_EQ(relayed.transport.state(), RescueTransportState::Listening);
        CHECK(relayed.transport.transientBuffersClearForTesting());
        CryptoProvider::secureZero(&changed, sizeof(changed));
        CryptoProvider::secureZero(authentication, sizeof(authentication));
    }

    Fixture legacy_wire;
    CHECK(legacy_wire.begin());
    CHECK_EQ(legacy_wire.transport.acceptClient(client, peer, 101),
             RescueTransportStatus::Ok);
    channel = makeChannel(client, peer);
    CHECK_EQ(legacy_wire.transport.tlsReady(channel, 102),
             RescueTransportStatus::Ok);
    CHECK(makeAuthenticationFrame(
        legacy_wire.runtime.frames.back(), client, authentication));
    authentication[4] = kRescueOtaSessionProtocolVersion;
    CHECK_EQ(legacy_wire.transport.receiveAuthenticationBytes(
                 authentication, sizeof(authentication), 103),
             RescueTransportStatus::ProtocolFault);
    CHECK_EQ(legacy_wire.session.authenticate_count, 0);
    CHECK_EQ(legacy_wire.runtime.restart_count, 0);
    CHECK(legacy_wire.transport.transientBuffersClearForTesting());
    std::vector<uint8_t> v1_challenge =
        legacy_wire.runtime.frames.back();
    v1_challenge[4] = kRescueOtaSessionProtocolVersion;
    memset(&decoded, 0xA5, sizeof(decoded));
    CHECK(!decodeRescueTransportChallengeFrame(
        v1_challenge.data(), v1_challenge.size(), decoded));
    CHECK(allZero(reinterpret_cast<const uint8_t *>(&decoded),
                  sizeof(decoded)));
    CryptoProvider::secureZero(authentication, sizeof(authentication));
    CryptoProvider::secureZero(&decoded, sizeof(decoded));
    return true;
}

bool testDeadlineAbortAndClockRegression() {
    Fixture deadline;
    CHECK(deadline.begin());
    CHECK(connectAndAuthenticate(deadline));
    const std::vector<uint8_t> manifest = makeSessionFrame(
        RescueOtaSessionFrameType::Manifest, 0, kOtaManifestV2Bytes, 0x20);
    CHECK_EQ(deadline.transport.receiveApplicationBytes(
                 manifest.data(), manifest.size(), 104),
             RescueTransportStatus::Ok);
    CHECK_EQ(deadline.session.state_value,
             RescueOtaSessionState::Streaming);
    deadline.session.deadline = 110;
    CHECK_EQ(deadline.transport.tick(110),
             RescueTransportStatus::DeadlineExceeded);
    CHECK_EQ(deadline.session.abort_count, 1);
    CHECK_EQ(deadline.runtime.restart_count, 0);
    CHECK(deadline.transport.transientBuffersClearForTesting());

    Fixture regression;
    CHECK(regression.begin());
    CHECK(connectAndAuthenticate(regression));
    CHECK_EQ(regression.transport.receiveApplicationBytes(
                 manifest.data(), manifest.size(), 105),
             RescueTransportStatus::Ok);
    CHECK_EQ(regression.transport.tick(104),
             RescueTransportStatus::ClockRegressed);
    CHECK_EQ(regression.session.abort_count, 1);
    CHECK_EQ(regression.runtime.restart_count, 0);
    CHECK(regression.transport.transientBuffersClearForTesting());
    return true;
}

bool testAutomaticOneShotManifestInstallAndExactRestartOrder() {
    Fixture fixture;
    CHECK(fixture.begin());
    CHECK(connectAndAuthenticate(fixture));
    fixture.audit.clear();
    CHECK_EQ(finishSuccessfulApplication(fixture),
             RescueTransportStatus::Completed);
    CHECK_EQ(fixture.session.verify_count, 1);
    CHECK_EQ(fixture.session.begin_count, 1);
    CHECK_EQ(fixture.session.complete_count, 1);
    CHECK_EQ(fixture.session.authenticated_context_count, 3);
    CHECK(!fixture.session.install_admission_ready);
    CHECK_EQ(fixture.session.prepare_restart_count, 1);
    CHECK_EQ(fixture.runtime.restart_count, 1);
    CHECK_EQ(fixture.transport.state(), RescueTransportState::RestartPending);
    CHECK(fixture.transport.transientBuffersClearForTesting());
    const std::vector<std::string> expected = {
        "writeCompleted", "finishClientResponse", "closeClient",
        "stopDiscovery", "stopListener", "prepareRestart",
        "clearIdentity", "restart"};
    CHECK(fixture.audit == expected);
    return true;
}

bool testFragmentedAndCoalescedApplicationFraming() {
    // A fragmented manifest header/payload followed by a coalesced first chunk
    // and finish is authorized at the exact manifest boundary.
    {
        Fixture fixture;
        CHECK(fixture.begin());
        CHECK(connectAndAuthenticate(fixture));
        const std::vector<uint8_t> wire = makeApplicationSequence(7);
        CHECK_EQ(fixture.transport.receiveApplicationBytes(
                     wire.data(), 5, 104),
                 RescueTransportStatus::NeedMore);
        CHECK_EQ(fixture.session.verify_count, 0);
        CHECK_EQ(fixture.session.begin_count, 0);
        CHECK_EQ(fixture.session.chunk_count, 0);
        CHECK_EQ(fixture.transport.receiveApplicationBytes(
                     wire.data() + 5, 100, 105),
                 RescueTransportStatus::NeedMore);
        CHECK_EQ(fixture.session.verify_count, 0);
        CHECK_EQ(fixture.session.chunk_count, 0);
        CHECK_EQ(fixture.transport.receiveApplicationBytes(
                     wire.data() + 105, wire.size() - 105, 106),
                 RescueTransportStatus::Completed);
        CHECK_EQ(fixture.session.verify_count, 1);
        CHECK_EQ(fixture.session.begin_count, 1);
        CHECK_EQ(fixture.session.chunk_count, 1);
        CHECK_EQ(fixture.session.finish_count, 1);
        CHECK_EQ(fixture.runtime.restart_count, 1);
    }

    // The exact configured TLS-read maximum is accepted without a larger
    // staging buffer; one byte beyond it closes the pre-install client and
    // cannot reach authority, image streaming, or restart.
    {
        Fixture exact;
        CHECK(exact.begin());
        CHECK(connectAndAuthenticate(exact));
        const size_t framing = kRescueTransportManifestFrameBytes +
            2U * kRescueOtaSessionFrameHeaderBytes;
        CHECK(exact.config.maximum_application_read_bytes > framing);
        const size_t chunk_length =
            exact.config.maximum_application_read_bytes - framing;
        const std::vector<uint8_t> wire =
            makeApplicationSequence(chunk_length);
        CHECK_EQ(wire.size(),
                 exact.config.maximum_application_read_bytes);
        CHECK_EQ(exact.transport.receiveApplicationBytes(
                     wire.data(), wire.size(), 104),
                 RescueTransportStatus::Completed);
        CHECK_EQ(exact.session.begin_count, 1);
        CHECK_EQ(exact.session.chunk_count, 1);
        CHECK_EQ(exact.runtime.restart_count, 1);
    }
    {
        Fixture overflow;
        CHECK(overflow.begin());
        CHECK(connectAndAuthenticate(overflow));
        std::vector<uint8_t> oversized(
            static_cast<size_t>(
                overflow.config.maximum_application_read_bytes) + 1U,
            0xA5);
        CHECK_EQ(overflow.transport.receiveApplicationBytes(
                     oversized.data(), oversized.size(), 104),
                 RescueTransportStatus::ProtocolFault);
        CHECK_EQ(overflow.session.verify_count, 0);
        CHECK_EQ(overflow.session.begin_count, 0);
        CHECK_EQ(overflow.session.chunk_count, 0);
        CHECK_EQ(overflow.runtime.restart_count, 0);
        CHECK_EQ(overflow.transport.state(),
                 RescueTransportState::Listening);
        CHECK(overflow.transport.transientBuffersClearForTesting());
    }

    // Coalesced image bytes remain withheld if the authenticated operational
    // continuation cannot mint/consume its one-shot admission.
    {
        Fixture rejected;
        CHECK(rejected.begin());
        CHECK(connectAndAuthenticate(rejected));
        rejected.session.install_admission_ready = false;
        const std::vector<uint8_t> wire = makeApplicationSequence(32);
        CHECK_EQ(rejected.transport.receiveApplicationBytes(
                     wire.data(), wire.size(), 104),
                 RescueTransportStatus::SessionRejected);
        CHECK_EQ(rejected.session.verify_count, 1);
        CHECK_EQ(rejected.session.begin_count, 0);
        CHECK_EQ(rejected.session.chunk_count, 0);
        CHECK_EQ(rejected.session.finish_count, 0);
        CHECK_EQ(rejected.runtime.restart_count, 0);
        CHECK_EQ(rejected.transport.state(), RescueTransportState::Faulted);
        CHECK(rejected.transport.transientBuffersClearForTesting());
    }
    return true;
}

bool testMissingOneShotAdmissionFailsClosed() {
    Fixture fixture;
    CHECK(fixture.begin());
    CHECK(connectAndAuthenticate(fixture));
    fixture.session.install_admission_ready = false;
    const std::vector<uint8_t> manifest = makeSessionFrame(
        RescueOtaSessionFrameType::Manifest, 0, kOtaManifestV2Bytes, 0x20);
    CHECK_EQ(fixture.transport.receiveApplicationBytes(
                 manifest.data(), manifest.size(), 104),
             RescueTransportStatus::SessionRejected);
    CHECK_EQ(fixture.session.verify_count, 1);
    CHECK_EQ(fixture.session.begin_count, 0);
    CHECK_EQ(fixture.runtime.restart_count, 0);
    CHECK_EQ(fixture.transport.state(), RescueTransportState::Faulted);
    return true;
}

bool testCompletedWriteAndCloseNotifyNegatives() {
    {
        Fixture short_write;
        CHECK(short_write.begin());
        CHECK(connectAndAuthenticate(short_write));
        short_write.runtime.write_results.push_back(15);
        CHECK_EQ(finishSuccessfulApplication(short_write),
                 RescueTransportStatus::ShortWrite);
        CHECK_EQ(short_write.runtime.restart_count, 0);
        CHECK_EQ(short_write.session.prepare_restart_count, 0);
        CHECK(short_write.transport.transientBuffersClearForTesting());
    }
    {
        Fixture disconnected;
        CHECK(disconnected.begin());
        CHECK(connectAndAuthenticate(disconnected));
        disconnected.runtime.write_results.push_back(0);
        CHECK_EQ(finishSuccessfulApplication(disconnected),
                 RescueTransportStatus::Disconnected);
        CHECK_EQ(disconnected.runtime.restart_count, 0);
    }
    {
        Fixture close_failure;
        CHECK(close_failure.begin());
        CHECK(connectAndAuthenticate(close_failure));
        close_failure.runtime.finish_results.push_back(-1);
        CHECK_EQ(finishSuccessfulApplication(close_failure),
                 RescueTransportStatus::IoFailure);
        CHECK_EQ(close_failure.runtime.restart_count, 0);
        CHECK_EQ(close_failure.session.prepare_restart_count, 0);
    }
    {
        Fixture peer_eof;
        CHECK(peer_eof.begin());
        CHECK(connectAndAuthenticate(peer_eof));
        peer_eof.runtime.finish_results.push_back(0);
        CHECK_EQ(finishSuccessfulApplication(peer_eof),
                 RescueTransportStatus::Disconnected);
        CHECK_EQ(peer_eof.runtime.restart_count, 0);
    }
    return true;
}

bool testCloseNotifyWouldBlockSuccessAndTimeout() {
    {
        Fixture retry;
        CHECK(retry.begin());
        CHECK(connectAndAuthenticate(retry));
        retry.runtime.finish_results.push_back(
            kRescueTransportWouldBlock);
        retry.runtime.finish_results.push_back(1);
        CHECK_EQ(finishSuccessfulApplication(retry),
                 RescueTransportStatus::WouldBlock);
        CHECK_EQ(retry.runtime.restart_count, 0);
        CHECK_EQ(retry.transport.state(),
                 RescueTransportState::FlushingCompleted);
        CHECK_EQ(retry.transport.tick(107),
                 RescueTransportStatus::Completed);
        CHECK_EQ(retry.runtime.restart_count, 1);
    }
    {
        Fixture timeout;
        timeout.config.completed_response_flush_timeout_ms = 5;
        CHECK(timeout.begin());
        CHECK(connectAndAuthenticate(timeout));
        timeout.runtime.finish_results.push_back(
            kRescueTransportWouldBlock);
        CHECK_EQ(finishSuccessfulApplication(timeout),
                 RescueTransportStatus::WouldBlock);
        CHECK_EQ(timeout.transport.tick(111),
                 RescueTransportStatus::DeadlineExceeded);
        CHECK_EQ(timeout.runtime.restart_count, 0);
        CHECK_EQ(timeout.transport.state(), RescueTransportState::Expired);
    }
    {
        Fixture disconnect_while_flushing;
        CHECK(disconnect_while_flushing.begin());
        CHECK(connectAndAuthenticate(disconnect_while_flushing));
        disconnect_while_flushing.runtime.finish_results.push_back(
            kRescueTransportWouldBlock);
        CHECK_EQ(finishSuccessfulApplication(disconnect_while_flushing),
                 RescueTransportStatus::WouldBlock);
        CHECK_EQ(disconnect_while_flushing.transport.disconnect(
                     RescueOtaDisconnectReason::PeerClosed, 107),
                 RescueTransportStatus::Disconnected);
        CHECK_EQ(disconnect_while_flushing.runtime.restart_count, 0);
    }
    return true;
}

bool testChallengeWriteFailuresNeverAuthenticate() {
    Fixture challenge_short;
    CHECK(challenge_short.begin());
    const uint64_t client = 7;
    const uint32_t peer = UINT32_C(0xC0A80102);
    CHECK_EQ(challenge_short.transport.acceptClient(client, peer, 101),
             RescueTransportStatus::Ok);
    challenge_short.runtime.write_results.push_back(8);
    RescueOtaTlsChannelObservation channel = makeChannel(client, peer);
    CHECK_EQ(challenge_short.transport.tlsReady(channel, 102),
             RescueTransportStatus::ShortWrite);
    CHECK_EQ(challenge_short.transport.state(),
             RescueTransportState::Listening);
    CHECK_EQ(challenge_short.session.authenticate_count, 0);
    CHECK_EQ(challenge_short.runtime.restart_count, 0);
    CHECK(challenge_short.transport.transientBuffersClearForTesting());
    return true;
}

} // namespace

int main() {
    struct TestCase {
        const char *name;
        bool (*run)();
    };
    const TestCase tests[] = {
        {"role2_working_set_allocation_exclusion_and_scrub",
         testRole2WorkingSetAllocationExclusionAndScrub},
        {"role2_inline_working_set_exclusion_reconstruction_and_scrub",
         testRole2InlineWorkingSetExclusionReconstructionAndScrub},
        {"role2_internal_object_allocation_failure_and_scrub",
         testRole2InternalObjectAllocationFailureAndScrub},
        {"role2_reservation_failure_at_every_owner_prevents_effects",
         testRole2ReservationFailureAtEveryOwnerPreventsEffects},
        {"discovery_scope_and_exporter_known_answers",
         testDiscoveryScopeAndExporterKnownAnswers},
        {"prerequisites_and_exact_discovery",
         testPrerequisitesAndExactDiscovery},
        {"one_client_rate_limit_and_recoverable_disconnect",
         testOneClientRateLimitAndRecoverableDisconnect},
        {"authentication_fragmentation_and_cleanup",
         testAuthenticationFragmentationAndCleanup},
        {"tls_binding_and_authenticated_install_context",
         testTlsBindingAndAuthenticatedInstallContext},
        {"reference_client_loopback_and_replay_mutation_rejection",
         testReferenceClientLoopbackAndReplayMutationRejection},
        {"deadline_abort_and_clock_regression",
         testDeadlineAbortAndClockRegression},
        {"automatic_one_shot_manifest_install_and_exact_restart_order",
         testAutomaticOneShotManifestInstallAndExactRestartOrder},
        {"fragmented_and_coalesced_application_framing",
         testFragmentedAndCoalescedApplicationFraming},
        {"missing_one_shot_admission_fails_closed",
         testMissingOneShotAdmissionFailsClosed},
        {"completed_write_and_close_notify_negatives",
         testCompletedWriteAndCloseNotifyNegatives},
        {"close_notify_would_block_success_and_timeout",
         testCloseNotifyWouldBlockSuccessAndTimeout},
        {"challenge_write_failures_never_authenticate",
         testChallengeWriteFailuresNeverAuthenticate},
    };
    size_t passed = 0;
    for (const TestCase &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "FAIL %s\n", test.name);
            return 1;
        }
        ++passed;
        printf("PASS %s\n", test.name);
    }
    printf("platform rescue transport: %zu/%zu passed\n", passed,
           sizeof(tests) / sizeof(tests[0]));
    return 0;
}
