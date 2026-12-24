#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <vector>
#include <new>
#include <type_traits>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/platform_rescue_ota.h"

using namespace rangelink::production;

#define CHECK(expression)                                                        \
    do {                                                                         \
        if (!(expression)) {                                                     \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,           \
                    __LINE__, #expression);                                      \
            return false;                                                        \
        }                                                                        \
    } while (false)

#define CHECK_EQ(left, right) CHECK((left) == (right))

namespace {

static_assert(!std::is_copy_constructible<
                  ProductionRescueOtaAuthenticator>::value,
              "authentication evidence must not be copyable");
static_assert(!std::is_copy_constructible<
                  ProductionRescueOtaInstaller>::value,
              "installer authority must not be copyable");
static_assert(!std::is_move_constructible<
                  ProductionRescueOtaInstaller>::value,
              "installer authority must not be movable");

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
    return aggregate == 0U;
}

bool hashBytes(const uint8_t *bytes, size_t length, uint8_t output[32]) {
    const ByteSpan span = {bytes, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

bool calculateLegacyV1ChallengeProof(
    const RescueOtaSessionBinding &binding,
    const RescueOtaTlsChannelObservation &channel,
    const RescueOtaChallenge &challenge,
    const uint8_t controller_proof_key[32],
    uint8_t output[32]
) {
    static const uint8_t domain[] =
        "RangeLink-v2/rescue-ota-controller-challenge-v1";
    uint8_t scalars[64] = {};
    writeBe64(scalars, binding.authority_serial);
    writeBe64(scalars + 8, binding.board_epoch);
    writeBe64(scalars + 16, binding.boot_session_nonce);
    writeBe64(scalars + 24, binding.credential_epoch);
    writeBe64(scalars + 32, binding.credential_generation);
    writeBe64(scalars + 40, binding.maintenance_intent_generation);
    writeBe64(scalars + 48, channel.client_id);
    writeBe32(scalars + 56, binding.credential_key_id);
    writeBe32(scalars + 60, channel.resolved_peer_ipv4);
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U},
        {scalars, sizeof(scalars)},
        {binding.board_id, sizeof(binding.board_id)},
        {binding.controller_credential_id,
         sizeof(binding.controller_credential_id)},
        {binding.controller_token_verifier,
         sizeof(binding.controller_token_verifier)},
        {binding.frozen_state_root, sizeof(binding.frozen_state_root)},
        {channel.tls_transcript_digest,
         sizeof(channel.tls_transcript_digest) +
             sizeof(channel.tls_session_nonce)},
        {challenge.nonce, sizeof(challenge.nonce)},
    };
    const bool valid = CryptoProvider::hmacSha256(
        controller_proof_key, 32, parts,
        sizeof(parts) / sizeof(parts[0]), output) == CryptoStatus::Ok;
    CryptoProvider::secureZero(scalars, sizeof(scalars));
    if (!valid) CryptoProvider::secureZero(output, 32);
    return valid;
}

struct Fixture {
    RescueOtaSessionBinding binding = {};
    RescueOtaTlsChannelObservation channel = {};
    RescueOtaAuthenticatedSessionClaims authenticated = {};
    MigrationRescueOtaSessionClaims claims = {};
    RescueOtaRuntimeObservation runtime = {};
    OtaManifestV2 manifest = {};
    OtaV2VerificationContext context = {};
    OtaImageDescriptor descriptor = {};
    uint8_t credential[32] = {};
    std::vector<uint8_t> image;
};

bool signManifest(OtaManifestV2 &manifest, const uint8_t private_key[32]) {
    static const uint8_t domain[] =
        "RangeLink-v2/ota-manifest-v2-signature";
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    CHECK_EQ(encodeOtaManifestV2Tbs(manifest, tbs), OtaStatus::Ok);
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U}, {tbs, sizeof(tbs)}};
    const bool signed_ok = CryptoProvider::p256SignRawLowS(
        private_key, parts, 2, manifest.signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return signed_ok;
}

bool makeFixture(Fixture &fixture) {
    fixture = Fixture{};
    fill(fixture.binding.board_id, sizeof(fixture.binding.board_id), 0x11);
    memcpy(fixture.binding.product_id, kRangeLinkOtaProductId, 16);
    fill(fixture.binding.rescue_image_digest, 32, 0x21);
    fill(fixture.binding.frozen_state_root, 32, 0x31);
    fill(fixture.binding.discovery_scope_hash, 32, 0x41);
    fill(fixture.binding.product_ca_spki_digest, 32, 0x51);
    fill(fixture.binding.tls_uri_san_digest, 32, 0x61);
    fill(fixture.binding.ota_public_key_digest, 32, 0x71);
    fixture.binding.authority_serial = 91;
    fixture.binding.board_epoch = 72;
    fixture.binding.boot_session_nonce = 92;
    fixture.binding.credential_epoch = 93;
    fixture.binding.credential_generation = 94;
    fixture.binding.credential_key_id = 95;
    fixture.binding.maintenance_intent_generation = 96;
    fixture.binding.rescue_software_version = 11;
    fixture.binding.intended_target_software_version = 12;
    fixture.binding.frozen_state_generation = 7;
    fixture.binding.exact_secure_version = 5;
    fixture.binding.running_rescue_partition = OtaPartition::Ota0;
    fixture.binding.running_rescue_partition_address =
        kCanonicalOta0Address;
    fixture.binding.running_rescue_partition_size =
        kCanonicalOtaPartitionBytes;
    fixture.binding.target_partition = OtaPartition::Ota1;
    fixture.binding.target_partition_address = kCanonicalOta1Address;
    fixture.binding.target_partition_size = kCanonicalOtaPartitionBytes;
    fixture.binding.intended_target_role = OtaImageRole::V5Operational;
    fixture.binding.intended_reader_abi = kRangeLinkOtaReaderAbi;
    fixture.binding.intended_writer_schema = kOtaV5StateSchemaVersion;
    fixture.binding.intended_readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    fixture.binding.intended_journal_abi = kRangeLinkOtaJournalAbi;
    fixture.binding.intended_authority_abi =
        kRangeLinkMigrationAuthorityAbi;
    fixture.binding.production_hardware_lockdown_complete = true;

    fill(fixture.credential, sizeof(fixture.credential), 0x81);
    fill(fixture.binding.controller_credential_id,
         sizeof(fixture.binding.controller_credential_id), 0x82);
    memcpy(fixture.binding.controller_token_verifier, fixture.credential,
           sizeof(fixture.binding.controller_token_verifier));

    fixture.descriptor.role = OtaImageRole::V5Operational;
    fixture.descriptor.reader_abi = kRangeLinkOtaReaderAbi;
    fixture.descriptor.writer_schema = kOtaV5StateSchemaVersion;
    fixture.descriptor.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    fixture.descriptor.journal_abi = kRangeLinkOtaJournalAbi;
    fixture.descriptor.authority_abi = kRangeLinkMigrationAuthorityAbi;
    fixture.descriptor.feature_mask = 0;
    fixture.descriptor.software_version = 12;
    fixture.descriptor.secure_version = 5;
    memcpy(fixture.descriptor.product_id, kRangeLinkOtaProductId, 16);
    uint8_t descriptor_bytes[kOtaImageDescriptorBytes] = {};
    CHECK_EQ(encodeOtaImageDescriptor(fixture.descriptor, descriptor_bytes),
             OtaImageDescriptorStatus::Ok);
    fixture.image.assign(512, 0xA5);
    memcpy(fixture.image.data() + 96, descriptor_bytes,
           sizeof(descriptor_bytes));
    fixture.binding.intended_target_image_size =
        static_cast<uint32_t>(fixture.image.size());
    CHECK(hashBytes(fixture.image.data(), fixture.image.size(),
                    fixture.binding.intended_target_image_digest));

    memcpy(fixture.manifest.product_id.bytes, kRangeLinkOtaProductId, 16);
    fixture.manifest.software_version = 12;
    fixture.manifest.secure_version = 5;
    fixture.manifest.target_partition = OtaPartition::Ota1;
    fixture.manifest.production_profile = true;
    fixture.manifest.image_role = OtaImageRole::V5Operational;
    fixture.manifest.target_partition_address = kCanonicalOta1Address;
    fixture.manifest.target_partition_size = kCanonicalOtaPartitionBytes;
    fixture.manifest.image_size = fixture.binding.intended_target_image_size;
    fixture.manifest.verified_image_length = fixture.manifest.image_size;
    memcpy(fixture.manifest.image_digest,
           fixture.binding.intended_target_image_digest, 32);
    fixture.manifest.reader_abi = kRangeLinkOtaReaderAbi;
    fixture.manifest.writer_schema = kOtaV5StateSchemaVersion;
    fixture.manifest.readable_schema_mask =
        fixture.binding.intended_readable_schema_mask;
    fixture.manifest.journal_abi = kRangeLinkOtaJournalAbi;
    fixture.manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;

    uint8_t private_key[32] = {};
    uint8_t public_key[65] = {};
    CHECK_EQ(CryptoProvider::generateP256KeyPair(private_key, public_key),
             CryptoStatus::Ok);
    CHECK(signManifest(fixture.manifest, private_key));
    CryptoProvider::secureZero(private_key, sizeof(private_key));
    memcpy(fixture.context.base.board_id.bytes, fixture.binding.board_id, 16);
    memcpy(fixture.context.base.product_id.bytes, kRangeLinkOtaProductId, 16);
    memcpy(fixture.context.base.ota_public_key, public_key,
           sizeof(public_key));
    fixture.context.base.installed_software_version =
        fixture.binding.rescue_software_version;
    fixture.context.base.minimum_secure_version = 5;
    fixture.context.base.inactive_partition = OtaPartition::Ota1;
    fixture.context.base.ota_key_provisioned = true;
    fixture.context.inactive_partition_address = kCanonicalOta1Address;
    fixture.context.inactive_partition_size = kCanonicalOtaPartitionBytes;
    fixture.context.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::V5Operational);
    fixture.context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
    fixture.context.required_journal_abi = kRangeLinkOtaJournalAbi;
    fixture.context.required_authority_abi =
        kRangeLinkMigrationAuthorityAbi;
    const ByteSpan key_span = {public_key, sizeof(public_key)};
    CHECK_EQ(CryptoProvider::sha256(
                 &key_span, 1, fixture.binding.ota_public_key_digest),
             CryptoStatus::Ok);
    CryptoProvider::secureZero(public_key, sizeof(public_key));

    uint8_t encoded[kOtaManifestV2Bytes] = {};
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    CHECK_EQ(encodeOtaManifestV2(fixture.manifest, encoded), OtaStatus::Ok);
    CHECK_EQ(encodeOtaManifestV2Tbs(fixture.manifest, tbs), OtaStatus::Ok);
    CHECK(hashBytes(encoded, sizeof(encoded),
                    fixture.binding.intended_verified_manifest_digest));

    MigrationRescueOtaSessionClaims &claims = fixture.claims;
    claims.authority_observation_serial = 70;
    claims.authority_record_generation = 71;
    fill(claims.authority_image_sha256, 32, 0x91);
    claims.board_epoch = fixture.binding.board_epoch;
    memcpy(claims.board_id, fixture.binding.board_id, 16);
    memcpy(claims.product_id, kRangeLinkOtaProductId, 16);
    claims.predecessor_kind = MigrationReceiptKind::Maintenance;
    claims.predecessor_receipt.generation = 73;
    claims.predecessor_receipt.phase =
        MigrationBoundOtaPhase::RescueMaintenanceConfirmed;
    fill(claims.predecessor_receipt.transaction_digest, 32, 0xA1);
    claims.maintenance_intent.generation =
        fixture.binding.maintenance_intent_generation;
    claims.frozen_legacy_source.schema = kPersistentSchemaVersionV4;
    claims.frozen_legacy_source.storage_generation =
        fixture.binding.frozen_state_generation;
    claims.frozen_legacy_source.board_epoch = claims.board_epoch;
    claims.frozen_legacy_source.encoded_length = 1024;
    memcpy(claims.frozen_legacy_source.image_sha256,
           fixture.binding.frozen_state_root, 32);
    claims.running_rescue.partition_type = kMigrationAppPartitionType;
    claims.running_rescue.partition_subtype =
        kMigrationOta0PartitionSubtype;
    claims.running_rescue.reader_abi = kRangeLinkOtaReaderAbi;
    claims.running_rescue.partition_address = kCanonicalOta0Address;
    claims.running_rescue.partition_size = kCanonicalOtaPartitionBytes;
    claims.running_rescue.image_length = 4096;
    claims.running_rescue.secure_version = 5;
    claims.running_rescue.software_version = 11;
    memcpy(claims.running_rescue.image_sha256,
           fixture.binding.rescue_image_digest, 32);
    claims.primary_partition.partition_type = kMigrationAppPartitionType;
    claims.primary_partition.partition_subtype =
        kMigrationOta1PartitionSubtype;
    claims.primary_partition.reader_abi = kRangeLinkOtaReaderAbi;
    claims.primary_partition.partition_address = kCanonicalOta1Address;
    claims.primary_partition.partition_size = kCanonicalOtaPartitionBytes;
    claims.primary_partition.image_length = 4096;
    claims.primary_partition.secure_version = 5;
    claims.primary_partition.software_version = 10;
    fill(claims.primary_partition.image_sha256, 32, 0xB1);
    MigrationOperationalTargetIdentity &target = claims.authorized_target;
    memcpy(target.product_id, kRangeLinkOtaProductId, 16);
    target.role = fixture.manifest.image_role;
    target.reader_abi = fixture.manifest.reader_abi;
    target.writer_schema = fixture.manifest.writer_schema;
    target.readable_schema_mask = fixture.manifest.readable_schema_mask;
    target.journal_abi = fixture.manifest.journal_abi;
    target.authority_abi = fixture.manifest.authority_abi;
    target.partition_type = kMigrationAppPartitionType;
    target.partition_subtype = kMigrationOta1PartitionSubtype;
    target.partition_address = kCanonicalOta1Address;
    target.partition_size = kCanonicalOtaPartitionBytes;
    target.image_length = fixture.manifest.image_size;
    target.verified_image_length = fixture.manifest.image_size;
    target.secure_version = fixture.manifest.secure_version;
    target.software_version = fixture.manifest.software_version;
    memcpy(target.image_sha256, fixture.manifest.image_digest, 32);
    memcpy(target.verified_manifest_sha256,
           fixture.binding.intended_verified_manifest_digest, 32);
    CHECK(hashBytes(tbs, sizeof(tbs), target.manifest_tbs_sha256));
    fill(target.ota_transaction_digest, 32, 0xC1);
    claims.secure_floor.source_image_secure_version = 5;
    claims.secure_floor.observed_hardware_secure_floor = 5;
    claims.lifecycle_state = MigrationLifecycleState::LegacyForbidden;
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    CryptoProvider::secureZero(tbs, sizeof(tbs));

    fixture.channel.client_id = 123;
    fixture.channel.resolved_peer_ipv4 = UINT32_C(0xC0A80102);
    fixture.channel.chain_status =
        RescueOtaTlsChainStatus::ValidatedToConfiguredProductCa;
    fixture.channel.uri_san_count = 1;
    memcpy(fixture.channel.tls_board_id, fixture.binding.board_id, 16);
    memcpy(fixture.channel.product_ca_spki_digest,
           fixture.binding.product_ca_spki_digest, 32);
    memcpy(fixture.channel.tls_uri_san_digest,
           fixture.binding.tls_uri_san_digest, 32);
    fill(fixture.channel.tls_transcript_digest, 32, 0xD1);
    fill(fixture.channel.tls_session_nonce, 32, 0xE1);

    ProductionRescueOtaAuthenticator authenticator;
    RescueOtaTlsChannelEvidence tls;
    RescueOtaChallenge challenge = {};
    RescueOtaChallengeProofContext proof_context = {};
    CHECK_EQ(authenticator.beginTlsChannel(
                 fixture.binding, fixture.channel, 1000, 5000, tls,
                 challenge, proof_context),
             PlatformRescueOtaStatus::Ok);
    RescueOtaChallengeResponse response = {};
    response.client_id = fixture.channel.client_id;
    CHECK(calculateRescueOtaChallengeProof(
        proof_context, fixture.credential, response.proof));
    RescueOtaAuthenticatedSession authenticated;
    CHECK_EQ(authenticator.authenticate(
                 fixture.binding, response, 1100, authenticated),
             PlatformRescueOtaStatus::Ok);
    CHECK(authenticator.consumeInstallClaims(fixture.authenticated));

    MigrationEvidenceVerifier::OperationalInstallFreshness &fresh =
        claims.freshness;
    fresh.pre_tls_admission_serial = fixture.binding.authority_serial;
    fresh.boot_session_nonce = fixture.binding.boot_session_nonce;
    fresh.observation_sequence = 74;
    fresh.credential_epoch = fixture.binding.credential_epoch;
    fresh.credential_generation = fixture.binding.credential_generation;
    fresh.credential_key_id = fixture.binding.credential_key_id;
    memcpy(fresh.controller_credential_id,
           fixture.binding.controller_credential_id,
           sizeof(fresh.controller_credential_id));
    memcpy(fresh.controller_token_verifier,
           fixture.binding.controller_token_verifier,
           sizeof(fresh.controller_token_verifier));
    memcpy(fresh.session_nonce, fixture.channel.tls_session_nonce, 32);
    memcpy(fresh.tls_transcript_sha256,
           fixture.channel.tls_transcript_digest, 32);
    CHECK(hashBytes(fixture.authenticated.challenge_nonce, 32,
                    fresh.challenge_sha256));
    memcpy(fresh.running_rescue_sha256,
           claims.running_rescue.image_sha256, 32);
    memcpy(fresh.running_rescue_capability.product_id,
           kRangeLinkOtaProductId, 16);
    fresh.running_rescue_capability.role = OtaImageRole::V5RescueMigrator;
    fresh.running_rescue_capability.reader_abi = kRangeLinkOtaReaderAbi;
    fresh.running_rescue_capability.writer_schema =
        kPersistentSchemaVersionV4;
    fresh.running_rescue_capability.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    fresh.running_rescue_capability.journal_abi = kRangeLinkOtaJournalAbi;
    fresh.running_rescue_capability.authority_abi =
        kRangeLinkMigrationAuthorityAbi;
    fresh.running_rescue_capability.verified_image_length =
        claims.running_rescue.image_length;
    fresh.authorized_target = target;
    fresh.hardware_observation_sequence = 75;
    fresh.hardware_hardening_flags =
        kMigrationRequiredHardwareHardeningFlags;
    fill(fresh.hardware_identity_sha256, 32, 0xF1);

    fixture.runtime.board_epoch = claims.board_epoch;
    fixture.runtime.boot_session_nonce = fixture.binding.boot_session_nonce;
    fixture.runtime.session_observation_sequence =
        fresh.observation_sequence;
    fixture.runtime.hardware_observation_sequence =
        fresh.hardware_observation_sequence;
    memcpy(fixture.runtime.board_id, fixture.binding.board_id, 16);
    fixture.runtime.hardware_hardening_flags =
        kMigrationRequiredHardwareHardeningFlags;
    memcpy(fixture.runtime.hardware_identity_sha256,
           fresh.hardware_identity_sha256, 32);
    fixture.runtime.running_rescue = claims.running_rescue;
    fixture.runtime.running_rescue_capability =
        fresh.running_rescue_capability;
    fixture.runtime.primary_partition = claims.primary_partition;
    fixture.runtime.running_from_rescue = true;
    fixture.runtime.stored_sta_profile_present = true;
    fixture.runtime.stored_sta_associated = true;
    return true;
}

enum class Failure : uint8_t {
    None,
    Observe,
    Begin,
    Arm,
    Write,
    Finish,
    Readback,
    StreamDigest,
    ReadbackDigest,
    Descriptor,
};

enum class MutationEvent : uint8_t {
    ReserveHandle,
    PublishIntent,
    ArmMutation,
    Write,
    Finish,
    FullReadback,
    CompleteIntent,
    Abort,
};

class FakePlatform final : public RescueOtaPlatformOps {
public:
    explicit FakePlatform(const Fixture &fixture)
        : failure(Failure::None), begin_count(0), arm_count(0), write_count(0),
          finish_count(0), abort_count(0), readback_count(0), bytes(),
          armed(false),
          trigger_reentry(false), reentry_attempted(false),
          reentry_status(RescueOtaInstallerStatus::Ok),
          reentry_installer(nullptr), events(nullptr), fixture_(fixture) {}
    Failure failure;
    size_t begin_count;
    size_t arm_count;
    size_t write_count;
    size_t finish_count;
    size_t abort_count;
    size_t readback_count;
    std::vector<uint8_t> bytes;
    bool armed;
    bool trigger_reentry;
    bool reentry_attempted;
    RescueOtaInstallerStatus reentry_status;
    ProductionRescueOtaInstaller *reentry_installer;
    std::vector<MutationEvent> *events;

    bool observeRuntime(RescueOtaRuntimeObservation &output) override {
        if (failure == Failure::Observe) return false;
        if (trigger_reentry && !reentry_attempted &&
            reentry_installer != nullptr) {
            reentry_attempted = true;
            reentry_status = reentry_installer->beginInstallForTesting(
                fixture_.manifest, fixture_.binding, fixture_.context,
                fixture_.binding.ota_public_key_digest);
        }
        output = fixture_.runtime;
        return true;
    }
    bool beginFlash(
        const OtaPartitionIdentity &, uint32_t exact_image_length
    ) override {
        ++begin_count;
        if (events != nullptr) events->push_back(MutationEvent::ReserveHandle);
        bytes.clear();
        bytes.reserve(exact_image_length);
        armed = false;
        return failure != Failure::Begin;
    }
    bool armFlashMutation() override {
        ++arm_count;
        if (events != nullptr) events->push_back(MutationEvent::ArmMutation);
        if (failure == Failure::Arm) return false;
        armed = true;
        return true;
    }
    bool writeFlash(
        uint32_t offset, const uint8_t *input, size_t length
    ) override {
        ++write_count;
        if (events != nullptr) events->push_back(MutationEvent::Write);
        if (!armed || failure == Failure::Write || offset != bytes.size()) {
            return false;
        }
        bytes.insert(bytes.end(), input, input + length);
        return true;
    }
    bool finishFlash(uint8_t output[32]) override {
        ++finish_count;
        if (events != nullptr) events->push_back(MutationEvent::Finish);
        if (failure == Failure::Finish ||
            !hashBytes(bytes.data(), bytes.size(), output)) return false;
        if (failure == Failure::StreamDigest) output[0] ^= 1U;
        return true;
    }
    void abortFlash() override {
        ++abort_count;
        if (events != nullptr) events->push_back(MutationEvent::Abort);
        armed = false;
    }
    bool fullReadback(
        const OtaPartitionIdentity &target, uint32_t exact_image_length,
        RescueOtaFullReadbackEvidence &output
    ) override {
        ++readback_count;
        if (events != nullptr) events->push_back(MutationEvent::FullReadback);
        if (failure == Failure::Readback) return false;
        output.partition = target;
        output.image_length = exact_image_length;
        if (!hashBytes(bytes.data(), bytes.size(), output.image_sha256)) {
            return false;
        }
        if (failure == Failure::ReadbackDigest) output.image_sha256[0] ^= 1U;
        output.descriptor = fixture_.descriptor;
        output.valid_descriptor_count = failure == Failure::Descriptor ? 2 : 1;
        return true;
    }
private:
    const Fixture &fixture_;
};

class FakeGate final : public RescueOtaTestAdmissionJournalGate {
public:
    bool allow = true;
    bool allow_complete = true;
    size_t count = 0;
    size_t complete_count = 0;
    bool intent_durable = false;
    std::vector<MutationEvent> *events = nullptr;
    bool consumeAdmissionAndPublishJournal(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &,
        VerifiedOtaTransaction &transaction
    ) override {
        ++count;
        if (events != nullptr) events->push_back(MutationEvent::PublishIntent);
        intent_durable = allow && admission.valid() && transaction.valid();
        return intent_durable;
    }
    bool completeTargetWriteIntent(
        const OtaTargetWriteReadbackEvidence &readback
    ) override {
        ++complete_count;
        if (events != nullptr) events->push_back(MutationEvent::CompleteIntent);
        const bool exact = readback.image_length != 0 &&
            readback.software_version != 0 &&
            readback.secure_version != 0 &&
            readback.capability.role == OtaImageRole::V5Operational;
        if (intent_durable && allow_complete && exact) {
            intent_durable = false;
            return true;
        }
        return false;
    }
};

bool runInstaller(
    Fixture &fixture,
    FakePlatform &platform,
    FakeGate &gate,
    bool complete
) {
    ProductionRescueOtaInstaller installer(platform);
    MigrationRescueOtaSessionAdmission admission;
    CHECK_EQ(installer.stageForTesting(
                 admission, fixture.claims, fixture.authenticated, gate),
             PlatformRescueOtaStatus::Ok);
    const RescueOtaInstallerStatus begun = installer.beginInstallForTesting(
        fixture.manifest, fixture.binding, fixture.context,
        fixture.binding.ota_public_key_digest);
    if (!complete) {
        CHECK(installer.oneShotAliasesDetachedForTesting());
        return begun != RescueOtaInstallerStatus::Ok;
    }
    CHECK_EQ(begun, RescueOtaInstallerStatus::Ok);
    CHECK(installer.oneShotAliasesDetachedForTesting());
    CHECK_EQ(gate.count, 1U);
    CHECK_EQ(platform.begin_count, 1U);
    CHECK_EQ(platform.arm_count, 1U);
    CHECK_EQ(installer.writeImageForTesting(
                 0, fixture.image.data(), fixture.image.size()),
             RescueOtaInstallerStatus::Ok);
    CHECK_EQ(installer.endImageStreamForTesting(),
             RescueOtaInstallerStatus::Ok);
    CHECK_EQ(gate.complete_count, 1U);
    RescueOtaInstallTerminalEvidence terminal;
    CHECK(installer.sealTerminalEvidence(terminal));
    CHECK(terminal.validForTesting());
    CHECK_EQ(installer.commitVerifiedInstallForTesting(),
             RescueOtaInstallerStatus::Ok);
    CHECK_EQ(installer.status(), PlatformRescueOtaStatus::Completed);
    return true;
}

bool testPolicyAndAuthenticatorRejectTamper() {
    const RescueOtaRole2ServicePolicy policy =
        RescueOtaRole2ServicePolicy::secureDefaults(true);
    CHECK(policy.valid());
    CHECK(policy.permitsStoredStaAssociation());
    CHECK(policy.permitsRescueDiscovery());
    CHECK(!policy.permitsNormalService(RescueNormalServiceBle));
    CHECK(!RescueOtaRole2ServicePolicy::secureDefaults(false).valid());
    RescueOtaRole2ServicePolicy forged_policy = policy;
    forged_policy.enabled_normal_services = RescueNormalServiceBle;
    CHECK(!forged_policy.valid());
    CHECK(!forged_policy.permitsNormalService(RescueNormalServiceBle));

    Fixture fixture;
    CHECK(makeFixture(fixture));
    ProductionRescueOtaAuthenticator authenticator;
    RescueOtaTlsChannelEvidence tls;
    RescueOtaChallenge challenge = {};
    RescueOtaChallengeProofContext proof_context = {};
    RescueOtaTlsChannelObservation tampered = fixture.channel;
    tampered.uri_san_count = 2;
    CHECK_EQ(authenticator.beginTlsChannel(
                 fixture.binding, tampered, 1, 10, tls, challenge,
                 proof_context),
             PlatformRescueOtaStatus::TlsIdentityRejected);
    tampered = fixture.channel;
    tampered.tls_uri_san_digest[0] ^= 1U;
    CHECK_EQ(authenticator.beginTlsChannel(
                 fixture.binding, tampered, 1, 10, tls, challenge,
                 proof_context),
             PlatformRescueOtaStatus::TlsIdentityRejected);

    RescueOtaSessionBinding zero_epoch = fixture.binding;
    zero_epoch.board_epoch = 0;
    CHECK_EQ(authenticator.beginTlsChannel(
                 zero_epoch, fixture.channel, 1, 10, tls, challenge,
                 proof_context),
             PlatformRescueOtaStatus::TlsIdentityRejected);

    CHECK_EQ(authenticator.beginTlsChannel(
                 fixture.binding, fixture.channel, 100, 50, tls, challenge,
                 proof_context),
             PlatformRescueOtaStatus::Ok);
    RescueOtaChallengeResponse bad_response = {};
    bad_response.client_id = fixture.channel.client_id;
    fill(bad_response.proof, sizeof(bad_response.proof), 0xEE);
    RescueOtaAuthenticatedSession rejected;
    CHECK_EQ(authenticator.authenticate(
                 fixture.binding, bad_response, 101, rejected),
             PlatformRescueOtaStatus::AuthenticationRejected);

    // A legacy v1 proof cannot be smuggled inside a v3 response. The core
    // authenticator recomputes the canonical v3 context with protected key.
    CHECK_EQ(authenticator.beginTlsChannel(
                 fixture.binding, fixture.channel, 150, 50, tls, challenge,
                 proof_context),
             PlatformRescueOtaStatus::Ok);
    RescueOtaChallengeResponse legacy_response = {};
    legacy_response.client_id = fixture.channel.client_id;
    CHECK(calculateLegacyV1ChallengeProof(
        fixture.binding, fixture.channel, challenge, fixture.credential,
        legacy_response.proof));
    CHECK_EQ(authenticator.authenticate(
                 fixture.binding, legacy_response, 151, rejected),
             PlatformRescueOtaStatus::AuthenticationRejected);

    // A self-consistent v3 proof over controller-mutated public selectors is
    // still rejected: returned context is value-bearing, not authority.
    CHECK_EQ(authenticator.beginTlsChannel(
                 fixture.binding, fixture.channel, 170, 50, tls, challenge,
                 proof_context),
             PlatformRescueOtaStatus::Ok);
    RescueOtaChallengeProofContext relayed_context = proof_context;
    ++relayed_context.board_epoch;
    RescueOtaChallengeResponse relayed_response = {};
    relayed_response.client_id = fixture.channel.client_id;
    CHECK(calculateRescueOtaChallengeProof(
        relayed_context, fixture.credential, relayed_response.proof));
    CHECK_EQ(authenticator.authenticate(
                 fixture.binding, relayed_response, 171, rejected),
             PlatformRescueOtaStatus::AuthenticationRejected);
    CryptoProvider::secureZero(&relayed_context,
                               sizeof(relayed_context));

    // A rotated credential tuple cannot reuse a challenge issued for the
    // previously sealed authority binding.
    for (uint8_t mismatch = 0; mismatch < 5U; ++mismatch) {
        CHECK_EQ(authenticator.beginTlsChannel(
                     fixture.binding, fixture.channel, 200 + mismatch,
                     50, tls, challenge, proof_context),
                 PlatformRescueOtaStatus::Ok);
        RescueOtaChallengeResponse rotated_response = {};
        rotated_response.client_id = fixture.channel.client_id;
        CHECK(calculateRescueOtaChallengeProof(
            proof_context, fixture.credential, rotated_response.proof));
        RescueOtaSessionBinding rotated_binding = fixture.binding;
        switch (mismatch) {
            case 0:
                ++rotated_binding.credential_epoch;
                break;
            case 1:
                ++rotated_binding.credential_generation;
                break;
            case 2:
                ++rotated_binding.credential_key_id;
                break;
            case 3:
                rotated_binding.controller_credential_id[0] ^= 1U;
                break;
            default:
                ++rotated_binding.board_epoch;
                break;
        }
        CHECK_EQ(authenticator.authenticate(
                     rotated_binding, rotated_response,
                     201 + mismatch, rejected),
                 PlatformRescueOtaStatus::AuthenticationRejected);
    }

    // Even a self-consistent exporter-bound proof from a different proof key
    // fails against the protected authority key.
    CHECK_EQ(authenticator.beginTlsChannel(
                 fixture.binding, fixture.channel, 300, 50, tls,
                 challenge, proof_context),
             PlatformRescueOtaStatus::Ok);
    uint8_t rotated_secret[32] = {};
    fill(rotated_secret, sizeof(rotated_secret), 0xD7);
    RescueOtaChallengeResponse rotated_token_response = {};
    rotated_token_response.client_id = fixture.channel.client_id;
    CHECK(calculateRescueOtaChallengeProof(
        proof_context, rotated_secret, rotated_token_response.proof));
    CHECK_EQ(authenticator.authenticate(
                 fixture.binding, rotated_token_response, 301, rejected),
             PlatformRescueOtaStatus::AuthenticationRejected);
    CryptoProvider::secureZero(rotated_secret, sizeof(rotated_secret));
    return true;
}

bool testInactiveSlotErrnoMatrixFailsClosed() {
    constexpr int32_t kSuccess = 0;
    constexpr int32_t kAlreadyInvalid = -1;
    constexpr int32_t kUnexpected = -2;
    CHECK(rescueOtaInvalidateOutcomeAcceptedForTesting(
        kSuccess, kSuccess, kAlreadyInvalid, true, true));
    CHECK(rescueOtaInvalidateOutcomeAcceptedForTesting(
        kAlreadyInvalid, kSuccess, kAlreadyInvalid, true, true));
    CHECK(!rescueOtaInvalidateOutcomeAcceptedForTesting(
        kUnexpected, kSuccess, kAlreadyInvalid, true, true));
    CHECK(!rescueOtaInvalidateOutcomeAcceptedForTesting(
        kSuccess, kSuccess, kAlreadyInvalid, false, true));
    CHECK(!rescueOtaInvalidateOutcomeAcceptedForTesting(
        kSuccess, kSuccess, kAlreadyInvalid, true, false));
    CHECK(!rescueOtaInvalidateOutcomeAcceptedForTesting(
        kAlreadyInvalid, kSuccess, kAlreadyInvalid, false, true));
    CHECK(!rescueOtaInvalidateOutcomeAcceptedForTesting(
        kAlreadyInvalid, kSuccess, kAlreadyInvalid, true, false));
    return true;
}

bool testInactiveTargetStateTransitionMatrixFailsClosed() {
    constexpr int32_t kSuccess = 0;
    constexpr int32_t kAbsent = -1;
    constexpr int32_t kIoFailure = -2;
    constexpr int32_t kValid = 1;
    constexpr int32_t kUndefined = 2;
    constexpr int32_t kInvalid = 3;
    constexpr int32_t kAborted = 4;
    constexpr int32_t kNew = 5;
    constexpr int32_t kPendingVerify = 6;
    constexpr int32_t kUnknown = 7;

    const auto accepted = [](int32_t result, int32_t state) {
        return rescueOtaInactiveTargetStateAcceptedForTesting(
            result, kSuccess, kAbsent, state, kValid, kUndefined,
            kInvalid, kAborted);
    };
    CHECK(accepted(kSuccess, kValid));
    CHECK(accepted(kSuccess, kUndefined));
    CHECK(accepted(kSuccess, kInvalid));
    CHECK(accepted(kSuccess, kAborted));
    // No OTA-data entry is absence evidence, independent of the unused state
    // output value. It is not interpreted as a fifth image state.
    CHECK(accepted(kAbsent, kUnknown));

    CHECK(!accepted(kSuccess, kNew));
    CHECK(!accepted(kSuccess, kPendingVerify));
    CHECK(!accepted(kSuccess, kUnknown));
    CHECK(!accepted(kIoFailure, kValid));
    CHECK(!accepted(kIoFailure, kUndefined));
    CHECK(!accepted(kIoFailure, kInvalid));
    CHECK(!accepted(kIoFailure, kAborted));
    return true;
}

bool testHappyInstallerAndTerminalEvidence() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    FakePlatform platform(fixture);
    FakeGate gate;
    return runInstaller(fixture, platform, gate, true);
}

bool testCoordinatorConstructorStartsDisabledWithZeroPolicy() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    FakePlatform platform(fixture);
    ProductionRescueOtaInstaller installer(platform);
    ProductionRescueOtaAuthenticator authenticator;
    alignas(ProductionRescueOtaCoordinator) uint8_t storage[
        sizeof(ProductionRescueOtaCoordinator)];
    memset(storage, 0xA5, sizeof(storage));
    ProductionRescueOtaCoordinator *coordinator =
        new (static_cast<void *>(storage)) ProductionRescueOtaCoordinator(
            authenticator, installer, platform);
    CHECK_EQ(coordinator->state(), RescueOtaSessionState::Disabled);
    CHECK(allZero(
        reinterpret_cast<const uint8_t *>(&coordinator->policy()),
        sizeof(coordinator->policy())));
    CHECK(!coordinator->policy().valid());
    coordinator->~ProductionRescueOtaCoordinator();
    return true;
}

bool testAuthorityAdmissionBindingMustMatchExpectedBinding() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    FakePlatform platform(fixture);
    ProductionRescueOtaInstaller installer(platform);
    ProductionRescueOtaAuthenticator authenticator;
    ProductionRescueOtaCoordinator coordinator(
        authenticator, installer, platform);
    RescueOtaSessionAdmission admission;
    CHECK(RescueOtaSessionAdmission::sealForTesting(
        fixture.binding, admission));
    RescueOtaSessionBinding substituted = fixture.binding;
    substituted.intended_target_image_digest[0] ^= 1U;
    CHECK_EQ(coordinator.arm(
                 admission, substituted,
                 RescueOtaRole2ServicePolicy::secureDefaults(true),
                 RescueOtaSessionConfig::secureDefaults(), 1),
             PlatformRescueOtaStatus::AdmissionRejected);
    CHECK(!admission.validForTesting());
    CHECK_EQ(platform.begin_count, 0U);
    CHECK(!installer.journalPublished());
    CHECK_EQ(coordinator.state(), RescueOtaSessionState::Disabled);
    CryptoProvider::secureZero(&substituted, sizeof(substituted));
    return true;
}

bool testManifestAndLiveTamperBeforeMutation() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    fixture.claims.authorized_target.manifest_tbs_sha256[0] ^= 1U;
    FakePlatform platform(fixture);
    FakeGate gate;
    CHECK(runInstaller(fixture, platform, gate, false));
    CHECK_EQ(gate.count, 0U);
    CHECK_EQ(platform.begin_count, 0U);

    CHECK(makeFixture(fixture));
    fixture.runtime.active_normal_services = RescueNormalServiceLan;
    FakePlatform service_platform(fixture);
    FakeGate service_gate;
    CHECK(runInstaller(fixture, service_platform, service_gate, false));
    CHECK_EQ(service_gate.count, 0U);
    CHECK_EQ(service_platform.begin_count, 0U);
    return true;
}

bool testFrozenContextKeyAndAdmissionNegatives() {
    // The manifest is unchanged, but a different staged 65-byte public key may
    // not be substituted after authorization.
    {
        Fixture fixture;
        CHECK(makeFixture(fixture));
        FakePlatform platform(fixture);
        FakeGate gate;
        ProductionRescueOtaInstaller installer(platform);
        MigrationRescueOtaSessionAdmission admission;
        CHECK_EQ(installer.stageForTesting(
                     admission, fixture.claims, fixture.authenticated, gate),
                 PlatformRescueOtaStatus::Ok);
        OtaV2VerificationContext substituted = fixture.context;
        uint8_t private_key[32] = {};
        uint8_t public_key[65] = {};
        CHECK_EQ(CryptoProvider::generateP256KeyPair(
                     private_key, public_key),
                 CryptoStatus::Ok);
        memcpy(substituted.base.ota_public_key, public_key,
               sizeof(public_key));
        CHECK_EQ(installer.beginInstallForTesting(
                     fixture.manifest, fixture.binding, substituted,
                     fixture.binding.ota_public_key_digest),
                 RescueOtaInstallerStatus::Rejected);
        CHECK_EQ(installer.status(),
                 PlatformRescueOtaStatus::ManifestRejected);
        CHECK_EQ(gate.count, 0U);
        CHECK_EQ(platform.begin_count, 0U);
        CryptoProvider::secureZero(private_key, sizeof(private_key));
        CryptoProvider::secureZero(public_key, sizeof(public_key));
        CryptoProvider::secureZero(&substituted, sizeof(substituted));
    }

    // A caller-supplied digest cannot replace the digest sealed into the
    // one-shot manifest authorization.
    {
        Fixture fixture;
        CHECK(makeFixture(fixture));
        FakePlatform platform(fixture);
        FakeGate gate;
        ProductionRescueOtaInstaller installer(platform);
        MigrationRescueOtaSessionAdmission admission;
        CHECK_EQ(installer.stageForTesting(
                     admission, fixture.claims, fixture.authenticated, gate),
                 PlatformRescueOtaStatus::Ok);
        uint8_t substituted_digest[32] = {};
        memcpy(substituted_digest, fixture.binding.ota_public_key_digest,
               sizeof(substituted_digest));
        substituted_digest[0] ^= 1U;
        CHECK_EQ(installer.beginInstallForTesting(
                     fixture.manifest, fixture.binding, fixture.context,
                     substituted_digest),
                 RescueOtaInstallerStatus::Rejected);
        CHECK_EQ(gate.count, 0U);
        CHECK_EQ(platform.begin_count, 0U);
        CryptoProvider::secureZero(substituted_digest,
                                   sizeof(substituted_digest));
    }

    // A policy context or board epoch from a different authorization cannot be
    // paired with the same signed manifest.
    {
        Fixture fixture;
        CHECK(makeFixture(fixture));
        FakePlatform platform(fixture);
        FakeGate gate;
        ProductionRescueOtaInstaller installer(platform);
        MigrationRescueOtaSessionAdmission admission;
        CHECK_EQ(installer.stageForTesting(
                     admission, fixture.claims, fixture.authenticated, gate),
                 PlatformRescueOtaStatus::Ok);
        OtaV2VerificationContext substituted = fixture.context;
        substituted.allowed_feature_mask = 1U;
        CHECK_EQ(installer.beginInstallForTesting(
                     fixture.manifest, fixture.binding, substituted,
                     fixture.binding.ota_public_key_digest),
                 RescueOtaInstallerStatus::Rejected);
        CHECK_EQ(gate.count, 0U);
        CHECK_EQ(platform.begin_count, 0U);
        CryptoProvider::secureZero(&substituted, sizeof(substituted));
    }
    {
        Fixture fixture;
        CHECK(makeFixture(fixture));
        FakePlatform platform(fixture);
        FakeGate gate;
        ProductionRescueOtaInstaller installer(platform);
        MigrationRescueOtaSessionAdmission admission;
        CHECK_EQ(installer.stageForTesting(
                     admission, fixture.claims, fixture.authenticated, gate),
                 PlatformRescueOtaStatus::Ok);
        RescueOtaSessionBinding substituted = fixture.binding;
        ++substituted.board_epoch;
        CHECK_EQ(installer.beginInstallForTesting(
                     fixture.manifest, substituted, fixture.context,
                     fixture.binding.ota_public_key_digest),
                 RescueOtaInstallerStatus::Rejected);
        CHECK_EQ(gate.count, 0U);
        CHECK_EQ(platform.begin_count, 0U);
        CryptoProvider::secureZero(&substituted, sizeof(substituted));
    }

    // Crypto resource exhaustion is distinct from a policy/key mismatch and
    // still precedes journal and flash mutation.
    {
        Fixture fixture;
        CHECK(makeFixture(fixture));
        FakePlatform platform(fixture);
        FakeGate gate;
        ProductionRescueOtaInstaller installer(platform);
        MigrationRescueOtaSessionAdmission admission;
        CHECK_EQ(installer.stageForTesting(
                     admission, fixture.claims, fixture.authenticated, gate),
                 PlatformRescueOtaStatus::Ok);
        installer.forceOtaKeyHashResourceLimitForTesting(true);
        CHECK_EQ(installer.beginInstallForTesting(
                     fixture.manifest, fixture.binding, fixture.context,
                     fixture.binding.ota_public_key_digest),
                 RescueOtaInstallerStatus::ResourceLimit);
        CHECK_EQ(installer.status(), PlatformRescueOtaStatus::ResourceLimit);
        CHECK_EQ(gate.count, 0U);
        CHECK_EQ(platform.begin_count, 0U);
    }
    return true;
}

bool testFailureAndReadbackTamperMatrix() {
    const Failure failures[] = {
        Failure::Observe, Failure::Begin, Failure::Arm, Failure::Write,
        Failure::Finish, Failure::Readback, Failure::StreamDigest,
        Failure::ReadbackDigest, Failure::Descriptor};
    for (Failure failure : failures) {
        Fixture fixture;
        CHECK(makeFixture(fixture));
        FakePlatform platform(fixture);
        platform.failure = failure;
        FakeGate gate;
        ProductionRescueOtaInstaller installer(platform);
        MigrationRescueOtaSessionAdmission admission;
        CHECK_EQ(installer.stageForTesting(
                     admission, fixture.claims, fixture.authenticated, gate),
                 PlatformRescueOtaStatus::Ok);
        const RescueOtaInstallerStatus begun =
            installer.beginInstallForTesting(
                fixture.manifest, fixture.binding, fixture.context,
                fixture.binding.ota_public_key_digest);
        if (failure == Failure::Observe || failure == Failure::Begin ||
            failure == Failure::Arm) {
            CHECK(begun != RescueOtaInstallerStatus::Ok);
            if (failure == Failure::Arm) {
                CHECK_EQ(gate.count, 1U);
                CHECK_EQ(platform.arm_count, 1U);
                CHECK_EQ(platform.write_count, 0U);
            }
            continue;
        }
        CHECK_EQ(begun, RescueOtaInstallerStatus::Ok);
        const RescueOtaInstallerStatus written =
            installer.writeImageForTesting(
                0, fixture.image.data(), fixture.image.size());
        if (failure == Failure::Write) {
            CHECK(written != RescueOtaInstallerStatus::Ok);
            continue;
        }
        CHECK_EQ(written, RescueOtaInstallerStatus::Ok);
        CHECK(installer.endImageStreamForTesting() !=
              RescueOtaInstallerStatus::Ok);
        RescueOtaInstallTerminalEvidence terminal;
        CHECK(!installer.sealTerminalEvidence(terminal));
    }
    return true;
}

bool testGateFailurePreventsFlash() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    FakePlatform platform(fixture);
    FakeGate gate;
    gate.allow = false;
    CHECK(runInstaller(fixture, platform, gate, false));
    CHECK_EQ(gate.count, 1U);
    // beginFlash is now a reversible SDK-handle reservation. Journal denial
    // must abort it before any write/erase mutation.
    CHECK_EQ(platform.begin_count, 1U);
    CHECK_EQ(platform.arm_count, 0U);
    CHECK_EQ(platform.write_count, 0U);
    CHECK_EQ(gate.complete_count, 0U);
    CHECK_EQ(platform.abort_count, 1U);
    CHECK(platform.bytes.empty());
    return true;
}

bool testReadbackCannotBypassIntentCompletion() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    FakePlatform platform(fixture);
    FakeGate gate;
    gate.allow_complete = false;
    ProductionRescueOtaInstaller installer(platform);
    MigrationRescueOtaSessionAdmission admission;
    CHECK_EQ(installer.stageForTesting(
                 admission, fixture.claims, fixture.authenticated, gate),
             PlatformRescueOtaStatus::Ok);
    CHECK_EQ(installer.beginInstallForTesting(
                 fixture.manifest, fixture.binding, fixture.context,
                 fixture.binding.ota_public_key_digest),
             RescueOtaInstallerStatus::Ok);
    CHECK_EQ(platform.begin_count, 1U);
    CHECK_EQ(platform.arm_count, 1U);
    CHECK_EQ(installer.writeImageForTesting(
                 0, fixture.image.data(), fixture.image.size()),
             RescueOtaInstallerStatus::Ok);
    CHECK(installer.endImageStreamForTesting() !=
          RescueOtaInstallerStatus::Ok);
    CHECK_EQ(gate.complete_count, 1U);
    CHECK(gate.intent_durable);
    RescueOtaInstallTerminalEvidence terminal;
    CHECK(!installer.sealTerminalEvidence(terminal));
    CHECK_EQ(installer.status(), PlatformRescueOtaStatus::JournalFailure);
    return true;
}

bool testMutationOrderIsReserveIntentArmWriteReadbackComplete() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    FakePlatform platform(fixture);
    FakeGate gate;
    std::vector<MutationEvent> events;
    platform.events = &events;
    gate.events = &events;
    CHECK(runInstaller(fixture, platform, gate, true));
    const std::vector<MutationEvent> expected = {
        MutationEvent::ReserveHandle,
        MutationEvent::PublishIntent,
        MutationEvent::ArmMutation,
        MutationEvent::Write,
        MutationEvent::Finish,
        MutationEvent::FullReadback,
        MutationEvent::CompleteIntent,
    };
    CHECK(events == expected);
    return true;
}

bool testFinishOomEquivalentLeavesIntentAndFreshRetrySucceeds() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    FakePlatform platform(fixture);
    FakeGate durable_gate;
    platform.failure = Failure::Finish;
    {
        ProductionRescueOtaInstaller first(platform);
        MigrationRescueOtaSessionAdmission admission;
        CHECK_EQ(first.stageForTesting(
                     admission, fixture.claims, fixture.authenticated,
                     durable_gate),
                 PlatformRescueOtaStatus::Ok);
        CHECK_EQ(first.beginInstallForTesting(
                     fixture.manifest, fixture.binding, fixture.context,
                     fixture.binding.ota_public_key_digest),
                 RescueOtaInstallerStatus::Ok);
        CHECK_EQ(first.writeImageForTesting(
                     0, fixture.image.data(), fixture.image.size()),
                 RescueOtaInstallerStatus::Ok);
        CHECK(first.endImageStreamForTesting() !=
              RescueOtaInstallerStatus::Ok);
        CHECK(durable_gate.intent_durable);
        CHECK_EQ(durable_gate.complete_count, 0U);
        CHECK(!platform.armed);
    }

    // Model reset/handle loss: a new installer has no volatile permit. A new
    // authenticated stage reserves a fresh offset-zero handle, republishes the
    // same durable intent idempotently and fully streams/readbacks the target.
    platform.failure = Failure::None;
    {
        ProductionRescueOtaInstaller retry(platform);
        MigrationRescueOtaSessionAdmission admission;
        CHECK_EQ(retry.stageForTesting(
                     admission, fixture.claims, fixture.authenticated,
                     durable_gate),
                 PlatformRescueOtaStatus::Ok);
        CHECK_EQ(retry.beginInstallForTesting(
                     fixture.manifest, fixture.binding, fixture.context,
                     fixture.binding.ota_public_key_digest),
                 RescueOtaInstallerStatus::Ok);
        CHECK_EQ(retry.writeImageForTesting(
                     0, fixture.image.data(), fixture.image.size()),
                 RescueOtaInstallerStatus::Ok);
        CHECK_EQ(retry.endImageStreamForTesting(),
                 RescueOtaInstallerStatus::Ok);
        CHECK(!durable_gate.intent_durable);
        CHECK_EQ(durable_gate.complete_count, 1U);
    }
    CHECK_EQ(platform.begin_count, 2U);
    CHECK_EQ(platform.arm_count, 2U);
    CHECK_EQ(platform.write_count, 2U);
    CHECK_EQ(platform.finish_count, 2U);
    CHECK_EQ(platform.readback_count, 1U);
    return true;
}

bool testInstallerWorkingSetRejectsReentryAndDetachesAliases() {
    Fixture fixture;
    CHECK(makeFixture(fixture));
    FakePlatform platform(fixture);
    FakeGate gate;
    ProductionRescueOtaInstaller installer(platform);
    MigrationRescueOtaSessionAdmission admission;
    CHECK(installer.resourcesReady());
    CHECK_EQ(installer.stageForTesting(
                 admission, fixture.claims, fixture.authenticated, gate),
             PlatformRescueOtaStatus::Ok);
    platform.reentry_installer = &installer;
    platform.trigger_reentry = true;
    CHECK_EQ(installer.beginInstallForTesting(
                 fixture.manifest, fixture.binding, fixture.context,
                 fixture.binding.ota_public_key_digest),
             RescueOtaInstallerStatus::Ok);
    CHECK(platform.reentry_attempted);
    CHECK_EQ(platform.reentry_status,
             RescueOtaInstallerStatus::ResourceLimit);
    CHECK_EQ(gate.count, 1U);
    CHECK_EQ(platform.begin_count, 1U);
    CHECK(installer.oneShotAliasesDetachedForTesting());
    installer.cancelStaged();
    CHECK_EQ(platform.abort_count, 1U);
    return true;
}

} // namespace

int main() {
    struct Test {
        const char *name;
        bool (*run)();
    } tests[] = {
        {"policy/auth tamper", testPolicyAndAuthenticatorRejectTamper},
        {"inactive-slot errno matrix",
         testInactiveSlotErrnoMatrixFailsClosed},
        {"inactive target-state transition matrix",
         testInactiveTargetStateTransitionMatrixFailsClosed},
        {"authority admission binding exact",
         testAuthorityAdmissionBindingMustMatchExpectedBinding},
        {"coordinator constructor zero policy",
         testCoordinatorConstructorStartsDisabledWithZeroPolicy},
        {"happy installer", testHappyInstallerAndTerminalEvidence},
        {"manifest/live tamper", testManifestAndLiveTamperBeforeMutation},
        {"frozen context/key/admission negatives",
         testFrozenContextKeyAndAdmissionNegatives},
        {"failure/readback matrix", testFailureAndReadbackTamperMatrix},
        {"journal gate failure", testGateFailurePreventsFlash},
        {"readback requires intent completion",
         testReadbackCannotBypassIntentCompletion},
        {"reserve-intent-arm-write-readback-complete order",
         testMutationOrderIsReserveIntentArmWriteReadbackComplete},
        {"finish OOM/reset leaves intent and retry succeeds",
         testFinishOomEquivalentLeavesIntentAndFreshRetrySucceeds},
        {"working-set reentry/alias detach",
         testInstallerWorkingSetRejectsReentryAndDetachesAliases},
    };
    size_t passed = 0;
    for (const Test &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "FAIL: %s\n", test.name);
            return 1;
        }
        ++passed;
    }
    printf("platform rescue OTA: PASS (%zu tests)\n", passed);
    return 0;
}
