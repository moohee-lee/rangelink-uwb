#include "test_support.h"

#include <string.h>

#include <type_traits>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/controller_challenge.h"
#include "rangelink_production/platform_role1_migration_transport.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

static_assert(sizeof(Role1MigrationTransportWireWorkspace) ==
                  kRole1MigrationExactWriteMaximumWireBytes,
              "the bridge must own exactly one bounded migration wire arena");
static_assert(!std::is_copy_constructible<
                  ProductionRole1MigrationLanTransport>::value,
              "the LAN migration transport must have one owner");

const uint8_t kTestTlsLeafSha256[32] = {0xA5U};

class MemoryStateStore final : public StateBlobStore {
public:
    MemoryStateStore()
        : fail_next_write(false), store_then_fail_next_write(false),
          writes(0), reads(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
    ) override {
        length = 0;
        ++reads;
        if (slot > 1 || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeSlot(
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        ++writes;
        const bool store_then_fail = store_then_fail_next_write;
        store_then_fail_next_write = false;
        if (fail_next_write) {
            fail_next_write = false;
            return false;
        }
        if (slot > 1 || input == nullptr ||
            length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return !store_then_fail;
    }

    uint8_t images[2][kPersistentImageMaximumBytes];
    size_t lengths[2];
    bool fail_next_write;
    bool store_then_fail_next_write;
    size_t writes;
    size_t reads;
};

RequestId requestId(uint8_t seed) {
    return fixedValue<RequestId>(seed);
}

bool makeTokenVerifier(
    const PersistentState &state,
    const FixedBytes<16> &credential,
    const uint8_t token[32],
    uint8_t output[32]
) {
    static const uint8_t domain[] =
        "RangeLink-v2/pairing-token-verifier";
    const ByteSpan spans[] = {
        {domain, sizeof(domain) - 1U},
        {state.provisioning.board_id.bytes,
         sizeof(state.provisioning.board_id.bytes)},
        {credential.bytes, sizeof(credential.bytes)},
        {token, 32},
    };
    return CryptoProvider::sha256(spans, 4, output) == CryptoStatus::Ok;
}

bool makeProtectedState(
    PersistentState &state,
    AtomicPersistentStore &atomic,
    MemoryStateStore &blobs,
    uint8_t token[32]
) {
    initializeEmptyState(state, 91);
    state.board_revision = 7;
    state.provisioning.board_identity_provisioned = true;
    state.provisioning.board_id = fixedValue<FixedBytes<16>>(0x11U);
    memset(state.provisioning.board_identity_private_key, 0x41,
           sizeof(state.provisioning.board_identity_private_key));
    state.provisioning.board_identity_public_key[0] = 0x04;
    memset(state.provisioning.board_identity_public_key + 1, 0x42, 64);
    memset(state.provisioning.board_identity_fingerprint, 0x43,
           sizeof(state.provisioning.board_identity_fingerprint));
    state.provisioning.ota_key_provisioned = true;
    state.provisioning.ota_public_key[0] = 0x04;
    memset(state.provisioning.ota_public_key + 1, 0x51, 64);
    state.provisioning.installed_software_version = 10;
    state.provisioning.minimum_secure_version = 5;

    PersistentPairing &pairing = state.pairing;
    pairing.claim_code_provisioned = true;
    pairing.claim_consumed = true;
    pairing.claim_generation = 1;
    pairing.claim_credential_id = fixedValue<FixedBytes<16>>(0x31U);
    pairing.pairing_provisioned = true;
    pairing.credential_id = pairing.claim_credential_id;
    pairing.key_id = 19;
    pairing.epoch = state.board_epoch;
    pairing.credential_generation = 3;
    pairing.next_receive_sequence = 77;
    pairing.next_transmit_sequence = 5000;
    for (size_t index = 0; index < 32; ++index) {
        token[index] = static_cast<uint8_t>(0xA0U + index);
    }
    if (!makeTokenVerifier(
            state, pairing.credential_id, token,
            pairing.token_verifier)) {
        return false;
    }
    PersistentLanResult &result = state.lan_results[0];
    result.occupied = true;
    result.epoch = pairing.epoch;
    result.sequence = 76;
    result.message_id = requestId(0x71U);
    memset(result.canonical_payload_hash, 0x63,
           sizeof(result.canonical_payload_hash));
    result.response_kind =
        static_cast<uint16_t>(LanMessageType::HelloResult);
    result.result_generation = state.board_revision;
    return atomic.commit(blobs, state) == StateCodecStatus::Ok;
}

template <typename Request>
bool bindMaintenanceControllerProof(
    const PersistentState &state,
    const LanEnvelope &envelope,
    Request &request,
    char exact_request[80]
) {
    static const char kTemplate[] =
        "{\"payload\":{\"controllerProof\":"
        "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}";
    static_assert(sizeof(kTemplate) <= 80U,
                  "maintenance proof test request grew");
    memcpy(exact_request, kTemplate, sizeof(kTemplate));
    char *proof_value = strstr(
        exact_request,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    if (proof_value == nullptr) return false;
    request.controller_proof_value = {
        reinterpret_cast<const uint8_t *>(proof_value), 43U};
    ControllerChallengeBinding challenge = {};
    memcpy(challenge.board_id, state.provisioning.board_id.bytes, 16U);
    memcpy(challenge.credential_id, state.pairing.credential_id.bytes, 16U);
    challenge.key_id = state.pairing.key_id;
    challenge.board_epoch = state.board_epoch;
    challenge.credential_generation =
        state.pairing.credential_generation;
    memcpy(challenge.session_nonce, envelope.session_nonce.bytes, 16U);
    memcpy(challenge.message_id, envelope.message_id.bytes, 16U);
    memcpy(challenge.tls_leaf_sha256, kTestTlsLeafSha256, 32U);
    if (hashControllerRequestTranscript(
            reinterpret_cast<const uint8_t *>(exact_request),
            sizeof(kTemplate) - 1U,
            request.controller_proof_value.data,
            request.controller_proof_value.length,
            challenge.request_transcript_sha256) !=
            ControllerChallengeStatus::Ok ||
        computeControllerChallengeProof(
            state.pairing.token_verifier, challenge,
            request.controller_proof) != ControllerChallengeStatus::Ok) {
        CryptoProvider::secureZero(&challenge, sizeof(challenge));
        return false;
    }
    char encoded[44] = {};
    size_t encoded_length = 0;
    const bool encoded_ok = encodeBase64UrlExact(
        request.controller_proof, sizeof(request.controller_proof),
        encoded, sizeof(encoded), encoded_length) == LanStatus::Ok &&
        encoded_length == 43U;
    if (encoded_ok) memcpy(proof_value, encoded, encoded_length);
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    CryptoProvider::secureZero(&challenge, sizeof(challenge));
    return encoded_ok;
}

bool makeManifest(
    uint8_t encoded[kOtaManifestV2Bytes]
) {
    OtaManifestV2 manifest = {};
    memcpy(manifest.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(manifest.product_id.bytes));
    manifest.software_version = 11;
    manifest.secure_version = 5;
    manifest.target_partition = OtaPartition::Ota1;
    manifest.production_profile = true;
    manifest.image_role = OtaImageRole::V5RescueMigrator;
    manifest.target_partition_address = kCanonicalOta1Address;
    manifest.target_partition_size = kCanonicalOtaPartitionBytes;
    manifest.image_size = 4096;
    manifest.verified_image_length = manifest.image_size;
    memset(manifest.image_digest, 0x81,
           sizeof(manifest.image_digest));
    manifest.reader_abi = kRangeLinkOtaReaderAbi;
    manifest.writer_schema = kPersistentSchemaVersionV4;
    manifest.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    manifest.journal_abi = kRangeLinkOtaJournalAbi;
    manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;
    manifest.feature_mask = kV5Phase2FeatureMask;
    memset(manifest.signature, 0x91, sizeof(manifest.signature));
    const bool encoded_ok = encodeOtaManifestV2(manifest, encoded) ==
        OtaStatus::Ok;
    CryptoProvider::secureZero(&manifest, sizeof(manifest));
    return encoded_ok;
}

Role1MigrationAuthenticatedSessionBinding makeBinding(
    const PersistentState &state,
    uint64_t serial,
    uint8_t nonce_seed
) {
    Role1MigrationAuthenticatedSessionBinding binding = {};
    binding.board_id = state.provisioning.board_id;
    binding.pairing_credential_id = state.pairing.credential_id;
    binding.credential_key_id = state.pairing.key_id;
    binding.credential_epoch = state.pairing.epoch;
    binding.session_serial = serial;
    binding.session_nonce = fixedValue<FixedBytes<16>>(nonce_seed);
    return binding;
}

Role1MigrationTransportPreFreezeIntent makeIntent(
    const Role1MigrationInitialOpenObservation &observation,
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    const uint8_t manifest_digest[32],
    Role1MaintenanceIngressPlane ingress_plane =
        Role1MaintenanceIngressPlane::LegacyApplicationSession
) {
    Role1MigrationTransportPreFreezeIntent intent = {};
    Role1MigrationTransportCampaignBinding &campaign =
        intent.expected_frozen_campaign;
    campaign.board_id = observation.binding.board_id;
    campaign.board_epoch = observation.board_epoch;
    campaign.pairing_credential_id =
        observation.binding.pairing_credential_id;
    campaign.credential_key_id = observation.binding.credential_key_id;
    campaign.credential_generation =
        observation.pairing_credential_generation;
    campaign.credential_epoch = observation.binding.credential_epoch;
    campaign.frozen_v4_generation =
        observation.expected_frozen_v4_generation;
    memcpy(campaign.frozen_v4_digest,
           observation.expected_frozen_v4_digest,
           sizeof(campaign.frozen_v4_digest));
    memcpy(campaign.signed_manifest_digest, manifest_digest,
           sizeof(campaign.signed_manifest_digest));
    campaign.root_campaign_operation_id = request.campaign_operation_id;
    intent.ingress_plane = ingress_plane;
    intent.expected_old_v4_generation = observation.v4_generation;
    memcpy(intent.expected_old_v4_digest, observation.v4_digest,
           sizeof(intent.expected_old_v4_digest));
    intent.initial_attempt_operation_id = envelope.message_id;
    intent.initial_session_serial = observation.binding.session_serial;
    intent.frozen_v4_receive_floor = observation.receive_floor;
    intent.migration_open_sequence = envelope.sequence;
    intent.reserved_transmit_begin = observation.next_transmit_sequence;
    intent.reserved_transmit_end = observation.reserved_transmit_end;
    return intent;
}

class FakeBarrier final : public Role1MigrationLanWriterBarrier {
public:
    FakeBarrier()
        : live_binding{}, active_binding{}, operation{}, live(false),
          boundary(false), frozen(false), finish_keep(false),
          boundary_calls(0), sticky_calls(0), freeze_calls(0) {}

    bool normalAuthenticatedBindingLive(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const override {
        return live && equal(binding, live_binding);
    }
    bool enterV4ReservationBoundary(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &operation_id
    ) override {
        ++boundary_calls;
        if (!normalAuthenticatedBindingLive(binding) || boundary) {
            return false;
        }
        active_binding = binding;
        operation = operation_id;
        boundary = true;
        return true;
    }
    bool bindStickyAuthenticatedSession(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &operation_id
    ) override {
        ++sticky_calls;
        if (boundary) return false;
        active_binding = binding;
        operation = operation_id;
        boundary = true;
        frozen = true;
        return true;
    }
    bool bindStickyAuthenticatedTransportAttempt(
        const Role1MigrationTransportRecord &,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &operation_id,
        uint64_t
    ) override {
        return frozenSessionMatches(binding, operation_id);
    }
    bool rejectStickyAuthenticatedTransportAttempt() override {
        return false;
    }
    bool stickyPreFreezeRecoveryBoundaryLive(
        const Role1MigrationTransportPreFreezeIntent &
    ) const override {
        return boundary && frozen;
    }
    bool freezeAllNormalWriters(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &operation_id
    ) override {
        ++freeze_calls;
        if (!frozenSessionMatches(binding, operation_id)) return false;
        frozen = true;
        return true;
    }
    bool frozenSessionLive(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &operation_id
    ) const override {
        return frozen && frozenSessionMatches(binding, operation_id);
    }
    void finishFrozenSession(
        const RequestId &operation_id,
        bool keep_frozen
    ) override {
        if (rangelink::core::fixedBytesEqual(operation, operation_id)) {
            finish_keep = keep_frozen;
            frozen = keep_frozen;
        }
    }

    static bool equal(
        const Role1MigrationAuthenticatedSessionBinding &left,
        const Role1MigrationAuthenticatedSessionBinding &right
    ) {
        return rangelink::core::fixedBytesEqual(left.board_id, right.board_id) &&
            rangelink::core::fixedBytesEqual(left.pairing_credential_id,
                                  right.pairing_credential_id) &&
            left.credential_key_id == right.credential_key_id &&
            left.credential_epoch == right.credential_epoch &&
            left.session_serial == right.session_serial &&
            rangelink::core::fixedBytesEqual(left.session_nonce,
                                  right.session_nonce);
    }
    bool frozenSessionMatches(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &operation_id
    ) const {
        return boundary && equal(binding, active_binding) &&
            rangelink::core::fixedBytesEqual(operation, operation_id);
    }

    Role1MigrationAuthenticatedSessionBinding live_binding;
    Role1MigrationAuthenticatedSessionBinding active_binding;
    RequestId operation;
    bool live;
    bool boundary;
    bool frozen;
    bool finish_keep;
    size_t boundary_calls;
    size_t sticky_calls;
    size_t freeze_calls;
};

class FakeEntropyClock final : public Role1MigrationLanEntropyClock {
public:
    FakeEntropyClock() : now(1700000000000ULL), seed(0xB1U) {}
    bool randomUuid(RequestId &output) override {
        output = requestId(seed++);
        output.bytes[6] = static_cast<uint8_t>(
            (output.bytes[6] & 0x0FU) | 0x40U);
        output.bytes[8] = static_cast<uint8_t>(
            (output.bytes[8] & 0x3FU) | 0x80U);
        return true;
    }
    uint64_t trustedEpochMilliseconds() const override { return now; }
    uint64_t now;
    uint8_t seed;
};

bool testExactV4ReservationAndStickyAuthentication() {
    MemoryStateStore blobs;
    AtomicPersistentStore atomic;
    PersistentState state = {};
    uint8_t token[32] = {};
    RL_CHECK(makeProtectedState(state, atomic, blobs, token));
    const uint64_t initial_generation = state.storage_generation;
    const uint64_t receive_floor = state.pairing.next_receive_sequence;
    const uint64_t transmit_high_watermark =
        state.pairing.next_transmit_sequence;
    PersistentLanResult results_before[kPersistentLanReplayCacheCapacity] = {};
    memcpy(results_before, state.lan_results, sizeof(results_before));

    uint8_t encoded_manifest[kOtaManifestV2Bytes] = {};
    RL_CHECK(makeManifest(encoded_manifest));
    LanMigrationOpenRequest request = {};
    request.campaign_operation_id = requestId(0x41U);
    memcpy(request.signed_manifest, encoded_manifest,
           sizeof(request.signed_manifest));
    LanEnvelope envelope = {};
    envelope.type = LanMessageType::MigrationOpen;
    envelope.message_id = requestId(0x51U);
    envelope.board_id = state.provisioning.board_id;
    envelope.pairing_credential_id = state.pairing.credential_id;
    envelope.key_id = state.pairing.key_id;
    envelope.epoch = state.pairing.epoch;
    envelope.sequence = receive_floor;
    envelope.session_nonce = fixedValue<FixedBytes<16>>(0x61U);
    const Role1MigrationAuthenticatedSessionBinding binding =
        makeBinding(state, initial_generation + 1U, 0x61U);

    FakeBarrier barrier;
    barrier.live = true;
    barrier.live_binding = binding;
    FakeEntropyClock clock;
    ProductionRole1MigrationLanPlatformOps platform;
    RL_CHECK(platform.begin(
        state, atomic, blobs, OtaImageSlot::Ota1, barrier, clock));
    Role1MigrationInitialOpenObservation observation = {};
    RL_CHECK(platform.observeInitialOpenReadOnly(
        envelope, request, binding,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        observation));
    RL_CHECK_EQ(observation.v4_generation, initial_generation);
    RL_CHECK_EQ(observation.receive_floor, receive_floor);
    RL_CHECK_EQ(observation.next_transmit_sequence,
                transmit_high_watermark);
    uint8_t manifest_digest[32] = {};
    const ByteSpan manifest_span = {
        encoded_manifest, sizeof(encoded_manifest)};
    RL_CHECK_EQ(CryptoProvider::sha256(
                    &manifest_span, 1, manifest_digest),
                CryptoStatus::Ok);
    Role1MigrationTransportPreparation preparation = {};
    RL_CHECK(platform.reserveInitialOpen(
        envelope, request, manifest_digest, observation,
        kRole1MigrationTransportRequiredTransmitReservation,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        preparation));
    RL_CHECK_EQ(barrier.boundary_calls, 1U);
    RL_CHECK(platform.reservationBoundaryCrossed());
    RL_CHECK(!platform.commitOutcomeAmbiguous());
    RL_CHECK_EQ(state.storage_generation, initial_generation + 1U);
    RL_CHECK_EQ(state.pairing.next_receive_sequence, receive_floor);
    RL_CHECK_EQ(state.pairing.next_transmit_sequence,
                transmit_high_watermark + 30U);
    RL_CHECK(memcmp(results_before, state.lan_results,
                    sizeof(results_before)) == 0);
    RL_CHECK_EQ(preparation.initial_session_serial,
                state.storage_generation);
    RL_CHECK_EQ(preparation.reserved_transmit_begin,
                transmit_high_watermark);
    RL_CHECK_EQ(preparation.reserved_transmit_end,
                transmit_high_watermark + 30U);
    RL_CHECK_EQ(preparation.migration_open_sequence, receive_floor);
    RL_CHECK(platform.beginAuthenticatedWriterFreeze(
        binding, envelope.message_id));
    RL_CHECK_EQ(barrier.freeze_calls, 1U);

    // Simulate a sticky reboot: session serial advances from the exact journal
    // record, while v4 RX remains untouched and exact.
    FakeBarrier sticky_barrier;
    FakeEntropyClock sticky_clock;
    ProductionRole1MigrationLanPlatformOps sticky_platform;
    RL_CHECK(sticky_platform.begin(
        state, atomic, blobs, OtaImageSlot::Ota1,
        sticky_barrier, sticky_clock));
    LanMigrationResumeRequest resume = {};
    resume.pairing_credential_id = state.pairing.credential_id;
    resume.challenge_nonce = fixedValue<FixedBytes<16>>(0xB1U);
    resume.credential_generation = state.pairing.credential_generation;
    resume.campaign_operation_id = request.campaign_operation_id;
    resume.attempt_operation_id = requestId(0x91U);
    memcpy(resume.signed_manifest, encoded_manifest,
           sizeof(resume.signed_manifest));
    LanEnvelope resume_envelope = {};
    resume_envelope.protocol_major = 2;
    resume_envelope.protocol_minor = 0;
    resume_envelope.type = LanMessageType::MigrationResume;
    resume_envelope.message_id = requestId(0xA1U);
    resume_envelope.board_id = state.provisioning.board_id;
    resume_envelope.pairing_credential_id = state.pairing.credential_id;
    resume_envelope.key_id = state.pairing.key_id;
    resume_envelope.epoch = state.pairing.epoch;
    resume_envelope.sequence = receive_floor;
    resume_envelope.session_nonce = fixedValue<FixedBytes<16>>(0xB1U);
    char resume_wire[80] = {};
    RL_CHECK(bindMaintenanceControllerProof(
        state, resume_envelope, resume, resume_wire));
    Role1MigrationStickyResumeObservation resumed = {};

    FakeBarrier direct_gap_barrier;
    FakeEntropyClock direct_gap_clock;
    ProductionRole1MigrationLanPlatformOps direct_gap_platform;
    RL_CHECK(direct_gap_platform.begin(
        state, atomic, blobs, OtaImageSlot::Ota1,
        direct_gap_barrier, direct_gap_clock));
    resume_envelope.sequence = receive_floor +
        rangelink::protocol::
            kLanMaintenanceMaximumAuthenticatedForwardGap;
    RL_CHECK(direct_gap_platform.authenticateStickyResume(
        resume_envelope, resume,
        reinterpret_cast<const uint8_t *>(resume_wire),
        strlen(resume_wire), kTestTlsLeafSha256, preparation.campaign,
        Role1MaintenanceIngressPlane::DirectMaintenanceSession,
        receive_floor, preparation.initial_session_serial, resumed));
    RL_CHECK_EQ(direct_gap_barrier.sticky_calls, 1U);

    FakeBarrier oversized_gap_barrier;
    FakeEntropyClock oversized_gap_clock;
    ProductionRole1MigrationLanPlatformOps oversized_gap_platform;
    RL_CHECK(oversized_gap_platform.begin(
        state, atomic, blobs, OtaImageSlot::Ota1,
        oversized_gap_barrier, oversized_gap_clock));
    resume_envelope.sequence += 1U;
    RL_CHECK(!oversized_gap_platform.authenticateStickyResume(
        resume_envelope, resume,
        reinterpret_cast<const uint8_t *>(resume_wire),
        strlen(resume_wire), kTestTlsLeafSha256, preparation.campaign,
        Role1MaintenanceIngressPlane::DirectMaintenanceSession,
        receive_floor, preparation.initial_session_serial, resumed));
    RL_CHECK_EQ(oversized_gap_barrier.sticky_calls, 0U);

    resume_envelope.sequence = receive_floor;
    RL_CHECK(sticky_platform.authenticateStickyResume(
        resume_envelope, resume,
        reinterpret_cast<const uint8_t *>(resume_wire),
        strlen(resume_wire), kTestTlsLeafSha256, preparation.campaign,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        receive_floor, preparation.initial_session_serial, resumed));
    RL_CHECK_EQ(resumed.binding.session_serial,
                preparation.initial_session_serial + 1U);
    RL_CHECK_EQ(sticky_barrier.sticky_calls, 1U);
    Role1MigrationTransportRecord fresh_attempt = {};
    fresh_attempt.attempt_operation_id = resume.attempt_operation_id;
    fresh_attempt.session_serial = resumed.binding.session_serial;
    RL_CHECK(sticky_platform.bindFreshAuthenticatedAttempt(
        fresh_attempt, resumed.binding, resume.attempt_operation_id,
        resume_envelope.sequence));
    sticky_platform.rejectFreshAuthenticatedAttempt();
    RL_CHECK(!sticky_barrier.bindStickyAuthenticatedSession(
        resumed.binding, resume.attempt_operation_id));
    RL_CHECK_EQ(sticky_barrier.sticky_calls, 2U);
    resume_envelope.sequence += 1U;
    RL_CHECK(!sticky_platform.authenticateStickyResume(
        resume_envelope, resume,
        reinterpret_cast<const uint8_t *>(resume_wire),
        strlen(resume_wire), kTestTlsLeafSha256, preparation.campaign,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        receive_floor, resumed.binding.session_serial, resumed));
    CryptoProvider::secureZero(token, sizeof(token));
    CryptoProvider::secureZero(manifest_digest, sizeof(manifest_digest));
    return true;
}

bool testDirectMaintenanceOpenKeepsIndependentAppReceiveFloor() {
    MemoryStateStore blobs;
    AtomicPersistentStore atomic;
    PersistentState state = {};
    uint8_t token[32] = {};
    RL_CHECK(makeProtectedState(state, atomic, blobs, token));
    state.pairing.next_receive_sequence = 301U;
    RL_CHECK_EQ(atomic.commit(blobs, state), StateCodecStatus::Ok);
    const uint64_t initial_generation = state.storage_generation;
    const uint64_t transmit_floor = state.pairing.next_transmit_sequence;
    PersistentLanResult results_before[kPersistentLanReplayCacheCapacity] = {};
    memcpy(results_before, state.lan_results, sizeof(results_before));

    uint8_t encoded_manifest[kOtaManifestV2Bytes] = {};
    RL_CHECK(makeManifest(encoded_manifest));
    LanMigrationOpenRequest request = {};
    request.campaign_operation_id = requestId(0x43U);
    memcpy(request.signed_manifest, encoded_manifest,
           sizeof(request.signed_manifest));
    LanEnvelope envelope = {};
    envelope.type = LanMessageType::MigrationOpen;
    envelope.message_id = requestId(0x53U);
    envelope.board_id = state.provisioning.board_id;
    envelope.pairing_credential_id = state.pairing.credential_id;
    envelope.key_id = state.pairing.key_id;
    envelope.epoch = state.pairing.epoch;
    envelope.sequence = 7U;
    envelope.session_nonce = fixedValue<FixedBytes<16>>(0x63U);
    const Role1MigrationAuthenticatedSessionBinding binding =
        makeBinding(state, initial_generation + 1U, 0x63U);
    FakeBarrier barrier;
    barrier.live = true;
    barrier.live_binding = binding;
    FakeEntropyClock clock;
    ProductionRole1MigrationLanPlatformOps platform;
    RL_CHECK(platform.begin(
        state, atomic, blobs, OtaImageSlot::Ota1, barrier, clock));

    Role1MigrationInitialOpenObservation observation = {};
    RL_CHECK(!platform.observeInitialOpenReadOnly(
        envelope, request, binding,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        observation));
    RL_CHECK(platform.observeInitialOpenReadOnly(
        envelope, request, binding,
        Role1MaintenanceIngressPlane::DirectMaintenanceSession,
        observation));
    RL_CHECK_EQ(observation.receive_floor, 301U);
    uint8_t manifest_digest[32] = {};
    const ByteSpan manifest_span = {
        encoded_manifest, sizeof(encoded_manifest)};
    RL_CHECK_EQ(CryptoProvider::sha256(
                    &manifest_span, 1, manifest_digest),
                CryptoStatus::Ok);
    Role1MigrationTransportPreparation preparation = {};
    RL_CHECK(platform.reserveInitialOpen(
        envelope, request, manifest_digest, observation,
        kRole1MigrationTransportRequiredTransmitReservation,
        Role1MaintenanceIngressPlane::DirectMaintenanceSession,
        preparation));
    RL_CHECK_EQ(preparation.frozen_v4_receive_floor, 301U);
    RL_CHECK_EQ(preparation.migration_open_sequence, 7U);
    RL_CHECK_EQ(state.pairing.next_receive_sequence, 301U);
    RL_CHECK_EQ(state.pairing.next_transmit_sequence,
                transmit_floor +
                    kRole1MigrationTransportRequiredTransmitReservation);
    RL_CHECK(memcmp(results_before, state.lan_results,
                    sizeof(results_before)) == 0);
    CryptoProvider::secureZero(token, sizeof(token));
    CryptoProvider::secureZero(
        manifest_digest, sizeof(manifest_digest));
    return true;
}

bool testCommitAmbiguityIsSticky() {
    MemoryStateStore blobs;
    AtomicPersistentStore atomic;
    PersistentState state = {};
    uint8_t token[32] = {};
    RL_CHECK(makeProtectedState(state, atomic, blobs, token));
    uint8_t manifest[kOtaManifestV2Bytes] = {};
    RL_CHECK(makeManifest(manifest));
    LanMigrationOpenRequest request = {};
    request.campaign_operation_id = requestId(0x22U);
    memcpy(request.signed_manifest, manifest, sizeof(manifest));
    LanEnvelope envelope = {};
    envelope.type = LanMessageType::MigrationOpen;
    envelope.message_id = requestId(0x23U);
    envelope.board_id = state.provisioning.board_id;
    envelope.pairing_credential_id = state.pairing.credential_id;
    envelope.key_id = state.pairing.key_id;
    envelope.epoch = state.pairing.epoch;
    envelope.sequence = state.pairing.next_receive_sequence;
    envelope.session_nonce = fixedValue<FixedBytes<16>>(0x24U);
    const Role1MigrationAuthenticatedSessionBinding binding =
        makeBinding(state, state.storage_generation + 1U, 0x24U);
    FakeBarrier barrier;
    barrier.live = true;
    barrier.live_binding = binding;
    FakeEntropyClock clock;
    ProductionRole1MigrationLanPlatformOps platform;
    RL_CHECK(platform.begin(
        state, atomic, blobs, OtaImageSlot::Ota1, barrier, clock));
    Role1MigrationInitialOpenObservation observation = {};
    RL_CHECK(platform.observeInitialOpenReadOnly(
        envelope, request, binding,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        observation));
    uint8_t digest[32] = {};
    const ByteSpan span = {manifest, sizeof(manifest)};
    RL_CHECK_EQ(CryptoProvider::sha256(&span, 1, digest),
                CryptoStatus::Ok);
    blobs.fail_next_write = true;
    Role1MigrationTransportPreparation preparation = {};
    RL_CHECK(!platform.reserveInitialOpen(
        envelope, request, digest, observation,
        kRole1MigrationTransportRequiredTransmitReservation,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        preparation));
    RL_CHECK(platform.reservationBoundaryCrossed());
    RL_CHECK(platform.commitOutcomeAmbiguous());
    RL_CHECK_EQ(barrier.boundary_calls, 1U);
    RL_CHECK(!platform.reserveInitialOpen(
        envelope, request, digest, observation,
        kRole1MigrationTransportRequiredTransmitReservation,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        preparation));
    RL_CHECK_EQ(barrier.boundary_calls, 1U);
    CryptoProvider::secureZero(token, sizeof(token));
    return true;
}

bool runPreFreezeRecoveryFromExactRoot(bool store_then_fail) {
    MemoryStateStore blobs;
    AtomicPersistentStore atomic;
    PersistentState state = {};
    uint8_t token[32] = {};
    RL_CHECK(makeProtectedState(state, atomic, blobs, token));
    PersistentLanResult results_before[kPersistentLanReplayCacheCapacity] = {};
    memcpy(results_before, state.lan_results, sizeof(results_before));

    uint8_t manifest[kOtaManifestV2Bytes] = {};
    RL_CHECK(makeManifest(manifest));
    LanMigrationOpenRequest request = {};
    request.campaign_operation_id = requestId(0x32U);
    memcpy(request.signed_manifest, manifest, sizeof(manifest));
    LanEnvelope envelope = {};
    envelope.type = LanMessageType::MigrationOpen;
    envelope.message_id = requestId(0x33U);
    envelope.board_id = state.provisioning.board_id;
    envelope.pairing_credential_id = state.pairing.credential_id;
    envelope.key_id = state.pairing.key_id;
    envelope.epoch = state.pairing.epoch;
    envelope.sequence = state.pairing.next_receive_sequence;
    envelope.session_nonce = fixedValue<FixedBytes<16>>(0x34U);
    const Role1MigrationAuthenticatedSessionBinding binding =
        makeBinding(state, state.storage_generation + 1U, 0x34U);
    FakeBarrier initial_barrier;
    initial_barrier.live = true;
    initial_barrier.live_binding = binding;
    FakeEntropyClock initial_clock;
    ProductionRole1MigrationLanPlatformOps initial_platform;
    RL_CHECK(initial_platform.begin(
        state, atomic, blobs, OtaImageSlot::Ota1,
        initial_barrier, initial_clock));
    Role1MigrationInitialOpenObservation observation = {};
    RL_CHECK(initial_platform.observeInitialOpenReadOnly(
        envelope, request, binding,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        observation));
    uint8_t manifest_digest[32] = {};
    const ByteSpan manifest_span = {manifest, sizeof(manifest)};
    RL_CHECK_EQ(CryptoProvider::sha256(
                    &manifest_span, 1, manifest_digest),
                CryptoStatus::Ok);
    const Role1MigrationTransportPreFreezeIntent intent = makeIntent(
        observation, envelope, request, manifest_digest);

    if (store_then_fail) {
        blobs.store_then_fail_next_write = true;
    } else {
        blobs.fail_next_write = true;
    }
    Role1MigrationTransportPreparation rejected = {};
    RL_CHECK(!initial_platform.reserveInitialOpen(
        envelope, request, manifest_digest, observation,
        kRole1MigrationTransportRequiredTransmitReservation,
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
        rejected));
    RL_CHECK(initial_platform.reservationBoundaryCrossed());
    RL_CHECK(initial_platform.commitOutcomeAmbiguous());

    // Simulate boot after either old-root survival or a full new-root write
    // whose caller observed failure. Both converge to the exact projected root.
    AtomicPersistentStore recovered_atomic;
    RL_CHECK_EQ(recovered_atomic.load(blobs, state), StateCodecStatus::Ok);
    const size_t writes_before_recovery = blobs.writes;
    FakeBarrier recovery_barrier;
    recovery_barrier.boundary = true;
    recovery_barrier.frozen = true;
    FakeEntropyClock recovery_clock;
    ProductionRole1MigrationLanPlatformOps recovery_platform;
    RL_CHECK(recovery_platform.begin(
        state, recovered_atomic, blobs, OtaImageSlot::Ota1,
        recovery_barrier, recovery_clock));
    Role1MigrationTransportPreparation recovered = {};
    RL_CHECK(recovery_platform.recoverPreFreezeIntent(intent, recovered));
    RL_CHECK_EQ(state.storage_generation,
                observation.expected_frozen_v4_generation);
    RL_CHECK_EQ(state.pairing.next_receive_sequence,
                observation.receive_floor);
    RL_CHECK_EQ(state.pairing.next_transmit_sequence,
                observation.reserved_transmit_end);
    RL_CHECK(memcmp(results_before, state.lan_results,
                    sizeof(results_before)) == 0);
    RL_CHECK_EQ(blobs.writes, writes_before_recovery +
        (store_then_fail ? 0U : 1U));
    RL_CHECK(memcmp(recovered.campaign.frozen_v4_digest,
                    observation.expected_frozen_v4_digest, 32) == 0);

    // A second boot on the exact frozen root is read-only/idempotent.
    AtomicPersistentStore second_atomic;
    RL_CHECK_EQ(second_atomic.load(blobs, state), StateCodecStatus::Ok);
    FakeBarrier second_barrier;
    second_barrier.boundary = true;
    second_barrier.frozen = true;
    FakeEntropyClock second_clock;
    ProductionRole1MigrationLanPlatformOps second_platform;
    RL_CHECK(second_platform.begin(
        state, second_atomic, blobs, OtaImageSlot::Ota1,
        second_barrier, second_clock));
    const size_t writes_before_idempotent = blobs.writes;
    Role1MigrationTransportPreparation idempotent = {};
    RL_CHECK(second_platform.recoverPreFreezeIntent(intent, idempotent));
    RL_CHECK_EQ(blobs.writes, writes_before_idempotent);

    // No generation/TX heuristic may admit a third root.
    AtomicPersistentStore third_atomic;
    RL_CHECK_EQ(third_atomic.load(blobs, state), StateCodecStatus::Ok);
    ++state.board_revision;
    FakeBarrier third_barrier;
    third_barrier.boundary = true;
    third_barrier.frozen = true;
    FakeEntropyClock third_clock;
    ProductionRole1MigrationLanPlatformOps third_platform;
    RL_CHECK(third_platform.begin(
        state, third_atomic, blobs, OtaImageSlot::Ota1,
        third_barrier, third_clock));
    Role1MigrationTransportPreparation third = {};
    RL_CHECK(!third_platform.recoverPreFreezeIntent(intent, third));
    RL_CHECK_EQ(blobs.writes, writes_before_idempotent);
    CryptoProvider::secureZero(token, sizeof(token));
    CryptoProvider::secureZero(manifest_digest, sizeof(manifest_digest));
    return true;
}

bool testPreFreezeRecoveryOldAndFrozenRoots() {
    return runPreFreezeRecoveryFromExactRoot(false) &&
        runPreFreezeRecoveryFromExactRoot(true);
}

class FakeServicePort final : public Role1MigrationLanServicePort {
public:
    FakeServicePort()
        : workspace(nullptr), current(
              Role1MigrationTransportServiceState::Uninitialized),
          initial_state(
              Role1MigrationTransportServiceState::StickyResumeRequired),
          exact_index(0), bind_calls(0), begin_calls(0), raw_calls(0),
          disconnect_calls(0),
          restart_allowed(false), recovery_restart(false) {}

    bool bindWireWorkspace(
        Role1MigrationTransportWireWorkspace &value
    ) override {
        ++bind_calls;
        if (workspace != nullptr) return false;
        workspace = &value;
        return true;
    }
    Role1MigrationTransportServiceStatus initialize() override {
        current = initial_state;
        return Role1MigrationTransportServiceStatus::Ok;
    }
    Role1MigrationTransportServiceStatus preflightInitial(
        const uint8_t *, size_t,
        const Role1MigrationAuthenticatedSessionBinding &,
        uint64_t, uint64_t, Role1MaintenanceIngressPlane
    ) override {
        return Role1MigrationTransportServiceStatus::InvalidState;
    }
    Role1MigrationTransportServiceStatus acceptInitial(
        const uint8_t *, size_t,
        const Role1MigrationAuthenticatedSessionBinding &,
        uint64_t, uint64_t, Role1MaintenanceIngressPlane
    ) override {
        return Role1MigrationTransportServiceStatus::InvalidState;
    }
    Role1MigrationTransportServiceStatus acceptResume(
        const uint8_t *, size_t, const uint8_t[32],
        uint64_t, uint64_t
    ) override {
        if (workspace == nullptr) {
            return Role1MigrationTransportServiceStatus::InvalidState;
        }
        current =
            Role1MigrationTransportServiceState::HelloResultWriteRequired;
        return Role1MigrationTransportServiceStatus::NeedExactWrite;
    }
    Role1MigrationTransportServiceStatus beginExactWrite(
        Role1MigrationExactWritePump &
    ) override {
        ++begin_calls;
        return Role1MigrationTransportServiceStatus::Ok;
    }
    Role1MigrationTransportServiceStatus pumpExactWrite(
        Role1MigrationTlsExactWriteIo &
    ) override {
        ++exact_index;
        if (exact_index == 1) {
            current = Role1MigrationTransportServiceState::
                MandatorySnapshotWriteRequired;
            return Role1MigrationTransportServiceStatus::NeedExactWrite;
        }
        if (exact_index == 2) {
            current =
                Role1MigrationTransportServiceState::ReadyWriteRequired;
            return Role1MigrationTransportServiceStatus::NeedExactWrite;
        }
        if (exact_index == 3) {
            current =
                Role1MigrationTransportServiceState::RawArtifactStreaming;
            return Role1MigrationTransportServiceStatus::
                NeedRawArtifactBytes;
        }
        current = Role1MigrationTransportServiceState::
            TerminalReciprocalCloseRequired;
        return Role1MigrationTransportServiceStatus::
            TerminalReciprocalCloseRequired;
    }
    Role1MigrationTransportServiceStatus pumpReciprocalClose(
        Role1MigrationTlsReciprocalCloseIo &
    ) override {
        current =
            Role1MigrationTransportServiceState::KeepFrozenHandoff;
        restart_allowed = true;
        return Role1MigrationTransportServiceStatus::KeepFrozen;
    }
    Role1MigrationTransportServiceStatus receiveRaw(
        const uint8_t *, size_t length, uint64_t, size_t &consumed
    ) override {
        ++raw_calls;
        consumed = length;
        current = Role1MigrationTransportServiceState::
            TerminalResultWriteRequired;
        return Role1MigrationTransportServiceStatus::NeedExactWrite;
    }
    Role1MigrationTransportServiceStatus disconnect(uint64_t) override {
        ++disconnect_calls;
        current = Role1MigrationTransportServiceState::StickyResumeRequired;
        return Role1MigrationTransportServiceStatus::ExactWriteFailure;
    }
    Role1MigrationTransportServiceStatus tick(uint64_t) override {
        if (current == Role1MigrationTransportServiceState::
                RawArtifactStreaming) {
            return Role1MigrationTransportServiceStatus::
                NeedRawArtifactBytes;
        }
        if (current == Role1MigrationTransportServiceState::
                TerminalReciprocalCloseRequired) {
            return Role1MigrationTransportServiceStatus::
                TerminalReciprocalCloseRequired;
        }
        if (current ==
            Role1MigrationTransportServiceState::KeepFrozenHandoff) {
            return Role1MigrationTransportServiceStatus::KeepFrozen;
        }
        return Role1MigrationTransportServiceStatus::NeedExactWrite;
    }
    Role1MigrationTransportServiceState state() const override {
        return current;
    }
    bool restartPermitted() const override { return restart_allowed; }
    bool recoveryRestartRequired() const override {
        return recovery_restart;
    }
    bool initialOpenJournalAbsent() const override { return true; }
    bool initialOpenCommitEvidence(
        const RequestId &,
        const RequestId &,
        const uint8_t[32],
        uint8_t journal_hash[32]
    ) const override {
        if (journal_hash == nullptr) return false;
        memset(journal_hash, 0xA5, 32);
        return true;
    }

    Role1MigrationTransportWireWorkspace *workspace;
    Role1MigrationTransportServiceState current;
    Role1MigrationTransportServiceState initial_state;
    size_t exact_index;
    size_t bind_calls;
    size_t begin_calls;
    size_t raw_calls;
    size_t disconnect_calls;
    bool restart_allowed;
    bool recovery_restart;
};

class UnusedWriteIo final : public Role1MigrationTlsExactWriteIo {
public:
    Role1MigrationTlsWriteResult writeRole1MigrationWireBytes(
        const uint8_t *, size_t
    ) override {
        return {Role1MigrationTlsWriteDisposition::Failure, -1};
    }
};

class UnusedCloseIo final : public Role1MigrationTlsReciprocalCloseIo {
public:
    Role1MigrationTlsCloseDisposition
    continueRole1MigrationReciprocalClose() override {
        return Role1MigrationTlsCloseDisposition::Failure;
    }
};

bool testTransportOrderingAndShutdownGate() {
    FakeServicePort service;
    ProductionRole1MigrationLanTransport transport(service);
    RL_CHECK_EQ(transport.initialize(),
                Role1MigrationLanTransportStatus::NeedFramedInput);
    RL_CHECK(transport.stickyResumeOnly());
    Role1MigrationTransportWireWorkspace workspace;
    RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
    Role1MigrationTransportWireWorkspace alias_workspace;
    RL_CHECK(!transport.bindBridgeOwnedWorkspace(alias_workspace));
    RL_CHECK_EQ(service.bind_calls, 1U);
    const uint8_t json[] = {'{', '}'};
    RL_CHECK_EQ(transport.acceptStickyResume(
                    json, sizeof(json), kTestTlsLeafSha256, 1, 2),
                Role1MigrationLanTransportStatus::NeedExactOutput);
    const uint8_t raw[] = {'R', '1', 'O', 'T'};
    size_t consumed = 9;
    RL_CHECK_EQ(transport.receiveRaw(raw, sizeof(raw), 3, consumed),
                Role1MigrationLanTransportStatus::InvalidState);
    RL_CHECK_EQ(consumed, 0U);
    RL_CHECK_EQ(service.raw_calls, 0U);
    UnusedWriteIo write_io;
    UnusedCloseIo close_io;
    RL_CHECK_EQ(transport.pumpExactOutput(write_io, close_io),
                Role1MigrationLanTransportStatus::NeedExactOutput);
    RL_CHECK_EQ(transport.pumpExactOutput(write_io, close_io),
                Role1MigrationLanTransportStatus::NeedExactOutput);
    RL_CHECK_EQ(transport.pumpExactOutput(write_io, close_io),
                Role1MigrationLanTransportStatus::NeedRawInput);
    RL_CHECK(transport.rawInputPermitted());
    RL_CHECK_EQ(transport.receiveRaw(raw, sizeof(raw), 4, consumed),
                Role1MigrationLanTransportStatus::NeedExactOutput);
    RL_CHECK_EQ(consumed, sizeof(raw));
    RL_CHECK_EQ(service.raw_calls, 1U);
    RL_CHECK_EQ(transport.pumpExactOutput(write_io, close_io),
                Role1MigrationLanTransportStatus::WantWrite);
    RL_CHECK_EQ(transport.state(),
                Role1MigrationLanTransportState::
                    TerminalReciprocalClose);
    RL_CHECK_EQ(transport.pumpExactOutput(write_io, close_io),
                Role1MigrationLanTransportStatus::NeedFrozenShutdown);
    RL_CHECK(transport.frozenShutdownRequired());
    RL_CHECK(!transport.restartRequested());
    RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
    RL_CHECK(transport.restartRequested());
    return true;
}

bool testStickyAllocationFailureRequestsRecovery() {
    {
        FakeServicePort service;
        ProductionRole1MigrationLanTransport transport(service);
        RL_CHECK_EQ(transport.initialize(),
                    Role1MigrationLanTransportStatus::NeedFramedInput);
        transport.reportPlatformResourceFailure();
        RL_CHECK(transport.frozenShutdownRequired());
        RL_CHECK(!transport.restartRequested());
        RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
        RL_CHECK(transport.restartRequested());
    }

    // A receipt-admission readback failure requires reboot even when the
    // downstream transport was still at its clean normal-open boundary.
    {
        FakeServicePort service;
        service.initial_state =
            Role1MigrationTransportServiceState::InitialOpenAllowed;
        ProductionRole1MigrationLanTransport transport(service);
        RL_CHECK_EQ(transport.initialize(),
                    Role1MigrationLanTransportStatus::NeedFramedInput);
        RL_CHECK_EQ(transport.state(),
                    Role1MigrationLanTransportState::
                        NormalAuthenticatedOpenOnly);
        transport.reportMaintenanceAdmissionFinalizationFailure();
        RL_CHECK(transport.frozenShutdownRequired());
        RL_CHECK_EQ(service.disconnect_calls, 0U);
        RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
        RL_CHECK(transport.restartRequested());
    }

    // If downstream already owns an exact-write attempt, the same failure
    // first abandons it through the service, then exposes the restart only
    // after the bridge confirms socket/listener shutdown and PII scrub.
    {
        FakeServicePort service;
        ProductionRole1MigrationLanTransport transport(service);
        RL_CHECK_EQ(transport.initialize(),
                    Role1MigrationLanTransportStatus::NeedFramedInput);
        Role1MigrationTransportWireWorkspace workspace;
        RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
        const uint8_t json[] = {'{', '}'};
        RL_CHECK_EQ(transport.acceptStickyResume(
                        json, sizeof(json), kTestTlsLeafSha256, 1, 2),
                    Role1MigrationLanTransportStatus::NeedExactOutput);
        transport.reportMaintenanceAdmissionFinalizationFailure();
        RL_CHECK_EQ(service.disconnect_calls, 1U);
        RL_CHECK(transport.frozenShutdownRequired());
        RL_CHECK(!transport.restartRequested());
        RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
        RL_CHECK(transport.restartRequested());
    }
    return true;
}

class ScriptPrimitive final : public Role1MigrationTlsPrimitiveIo {
public:
    ScriptPrimitive()
        : write_result{Role1MigrationTlsPrimitiveDisposition::Failure, -1},
          local_result{Role1MigrationTlsPrimitiveDisposition::Failure, -1},
          peer_result{Role1MigrationTlsPrimitiveDisposition::Failure, -1},
          write_calls(0), local_calls(0), peer_calls(0) {}
    Role1MigrationTlsPrimitiveResult writeOnce(
        const uint8_t *, size_t
    ) override {
        ++write_calls;
        return write_result;
    }
    Role1MigrationTlsPrimitiveResult flushLocalCloseNotify() override {
        ++local_calls;
        return local_result;
    }
    Role1MigrationTlsPrimitiveResult readPeerCloseNotify() override {
        ++peer_calls;
        return peer_result;
    }
    Role1MigrationTlsPrimitiveResult write_result;
    Role1MigrationTlsPrimitiveResult local_result;
    Role1MigrationTlsPrimitiveResult peer_result;
    size_t write_calls;
    size_t local_calls;
    size_t peer_calls;
};

bool testStrictTlsSingleCallAndReciprocalClose() {
    ScriptPrimitive primitive;
    StrictRole1MigrationTlsIo io(primitive);
    const uint8_t wire[8] = {};
    primitive.write_result = {
        Role1MigrationTlsPrimitiveDisposition::Progress, 7};
    Role1MigrationTlsWriteResult written =
        io.writeRole1MigrationWireBytes(wire, sizeof(wire));
    RL_CHECK_EQ(written.disposition,
                Role1MigrationTlsWriteDisposition::Progress);
    RL_CHECK_EQ(written.transferred, 7);
    RL_CHECK_EQ(primitive.write_calls, 1U);
    primitive.write_result = {
        Role1MigrationTlsPrimitiveDisposition::Eof, 0};
    written = io.writeRole1MigrationWireBytes(wire, sizeof(wire));
    RL_CHECK_EQ(written.disposition,
                Role1MigrationTlsWriteDisposition::Eof);

    primitive.local_result = {
        Role1MigrationTlsPrimitiveDisposition::Progress, 0};
    primitive.peer_result = {
        Role1MigrationTlsPrimitiveDisposition::Eof, 0};
    RL_CHECK_EQ(io.continueRole1MigrationReciprocalClose(),
                Role1MigrationTlsCloseDisposition::Eof);
    RL_CHECK_EQ(primitive.local_calls, 1U);
    RL_CHECK_EQ(primitive.peer_calls, 1U);

    // A WANT while flushing close_notify must not advance to peer reads.  Once
    // the local alert is flushed, an application byte is a protocol failure,
    // not evidence of reciprocal closure.
    io.reset();
    primitive.local_result = {
        Role1MigrationTlsPrimitiveDisposition::WantWrite, 0};
    RL_CHECK_EQ(io.continueRole1MigrationReciprocalClose(),
                Role1MigrationTlsCloseDisposition::WantWrite);
    RL_CHECK_EQ(primitive.local_calls, 2U);
    RL_CHECK_EQ(primitive.peer_calls, 1U);
    primitive.local_result = {
        Role1MigrationTlsPrimitiveDisposition::Progress, 0};
    primitive.peer_result = {
        Role1MigrationTlsPrimitiveDisposition::WantRead, 0};
    RL_CHECK_EQ(io.continueRole1MigrationReciprocalClose(),
                Role1MigrationTlsCloseDisposition::WantRead);
    RL_CHECK_EQ(primitive.local_calls, 3U);
    RL_CHECK_EQ(primitive.peer_calls, 2U);
    primitive.peer_result = {
        Role1MigrationTlsPrimitiveDisposition::Progress, 1};
    RL_CHECK_EQ(io.continueRole1MigrationReciprocalClose(),
                Role1MigrationTlsCloseDisposition::Failure);
    RL_CHECK_EQ(primitive.local_calls, 3U);
    RL_CHECK_EQ(primitive.peer_calls, 3U);

    io.reset();
    primitive.peer_result = {
        Role1MigrationTlsPrimitiveDisposition::PeerCloseNotify, 0};
    RL_CHECK_EQ(io.continueRole1MigrationReciprocalClose(),
                Role1MigrationTlsCloseDisposition::Complete);
    RL_CHECK_EQ(primitive.local_calls, 4U);
    RL_CHECK_EQ(primitive.peer_calls, 4U);
    return true;
}

} // namespace

bool testPlatformRole1MigrationTransport() {
    return testExactV4ReservationAndStickyAuthentication() &&
        testDirectMaintenanceOpenKeepsIndependentAppReceiveFloor() &&
        testCommitAmbiguityIsSticky() &&
        testPreFreezeRecoveryOldAndFrozenRoots() &&
        testTransportOrderingAndShutdownGate() &&
        testStickyAllocationFailureRequestsRecovery() &&
        testStrictTlsSingleCallAndReciprocalClose();
}
