#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <type_traits>
#include <memory>
#include <vector>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/trusted_role1_migration_plan.h"

using namespace rangelink::production;

#define CHECK(expression)                                                        \
    do {                                                                         \
        if (!(expression)) {                                                     \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,          \
                    __LINE__, #expression);                                      \
            return false;                                                        \
        }                                                                        \
    } while (false)

#define CHECK_EQ(left, right) CHECK((left) == (right))

namespace rangelink {
namespace production {

class Role1RescueValidationBootRetryAuthorizationTestAccess final {
public:
    static void seed(
        Role1RescueValidationBootRetryAuthorization &authorization,
        Role1RescueValidationBootRetryIssuer &issuer,
        const void *guard_identity,
        ProductionRole1MigrationPlanOwner &owner,
        AtomicOtaJournalStore &journal_issuer,
        OtaJournalBlobStore &journal_store,
        uint64_t authorization_serial,
        uint64_t observation_serial,
        uint64_t boot_nonce,
        const OtaJournalRecord &ota,
        const uint8_t signed_manifest_digest[32]
    ) {
        authorization.clear();
        authorization.valid_ = true;
        authorization.issuer_ = &issuer;
        authorization.guard_identity_ = guard_identity;
        authorization.owner_ = &owner;
        authorization.consumer_ = &owner.coordinator_;
        authorization.journal_issuer_ = &journal_issuer;
        authorization.journal_store_ = &journal_store;
        authorization.authorization_serial_ = authorization_serial;
        authorization.journal_observation_serial_ = observation_serial;
        authorization.boot_session_nonce_ = boot_nonce;
        authorization.journal_generation_ = ota.generation;
        authorization.ota_snapshot_ = ota;
        memcpy(authorization.transaction_digest_,
               ota.transaction.transaction_digest, 32);
        memcpy(authorization.board_id_, ota.transaction.board_id, 16);
        authorization.persistent_state_generation_ =
            ota.transaction.persistent_state_generation;
        memcpy(authorization.persistent_state_digest_,
               ota.transaction.persistent_state_digest, 32);
        authorization.source_partition_ = ota.transaction.source_partition;
        authorization.target_partition_ = ota.transaction.target_partition;
        memcpy(authorization.signed_manifest_digest_,
               signed_manifest_digest, 32);
    }

    static bool attach(
        ProductionRole1MigrationPlanOwner &owner,
        Role1RescueValidationBootRetryAuthorization &authorization
    ) {
        return owner.attachRescueValidationBootRetryAuthorization(
            authorization);
    }

    static bool consume(
        Role1RescueValidationBootRetryAuthorization &authorization,
        ProductionRole1MigrationPlanOwner &consumer_owner,
        AtomicOtaJournalStore &journal_issuer,
        OtaJournalBlobStore &journal_store,
        uint64_t current_observation_serial,
        const OtaJournalRecord &ota,
        const uint8_t expected_transaction_digest[32],
        const uint8_t canonical_signed_manifest_digest[32]
    ) {
        uint8_t workspace[kRole1OtaJournalSnapshotComparisonBytes] = {};
        return authorization.consume(
            consumer_owner.coordinator_, journal_issuer, journal_store,
            current_observation_serial, ota,
            expected_transaction_digest,
            canonical_signed_manifest_digest,
            workspace, sizeof(workspace));
    }
};

} // namespace production
} // namespace rangelink

namespace {

static_assert(!std::is_copy_constructible<
                  ProductionRole1RescueInstaller>::value,
              "role-1 installer authority must not be copyable");
static_assert(!std::is_copy_constructible<
                  VerifiedRole1RescueInstall>::value,
              "verified role-1 evidence must not be copyable");
static_assert(!std::is_copy_constructible<
                  TrustedRole1MigrationPlanCoordinator>::value,
              "trusted role-1 coordinator must not be copyable");
static_assert(!std::is_copy_constructible<
                  Role1RescueValidationBootRetryAuthorization>::value,
              "phase-12 boot authorization must not be copyable");
static_assert(!std::is_move_constructible<
                  Role1RescueValidationBootRetryAuthorization>::value,
              "phase-12 boot authorization must not be movable");

void fill(uint8_t *bytes, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        bytes[index] = static_cast<uint8_t>(seed + index * 7U);
    }
}

class SnapshotTransportStore final
    : public Role1MigrationTransportJournalBlobStore {
public:
    uint8_t images[2][kRole1MigrationTransportJournalEncodedBytes] = {};
    size_t lengths[2] = {};

    bool readRole1MigrationTransportSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1U || input == nullptr ||
            length != kRole1MigrationTransportJournalEncodedBytes) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }
};

rangelink::core::RequestId transportRequest(uint8_t seed) {
    rangelink::core::RequestId output = {};
    fill(output.bytes, sizeof(output.bytes), seed);
    return output;
}

bool makePreparedTransportRecord(
    Role1MigrationTransportRecord &record,
    SnapshotTransportStore *retained_store = nullptr
) {
    SnapshotTransportStore storage;
    Role1MigrationTransportJournalWorkingSet working;
    AtomicRole1MigrationTransportJournal journal(working);
    Role1MigrationTransportBootDecision decision = {};
    if (journal.load(storage, record, decision) !=
            Role1MigrationTransportStatus::Empty) {
        return false;
    }
    Role1MigrationTransportCampaignBinding campaign = {};
    fill(campaign.board_id.bytes, sizeof(campaign.board_id.bytes), 0x11);
    campaign.board_epoch = 41;
    fill(campaign.pairing_credential_id.bytes,
         sizeof(campaign.pairing_credential_id.bytes), 0x21);
    campaign.credential_key_id = 7;
    campaign.credential_generation = 9;
    campaign.credential_epoch = 11;
    campaign.frozen_v4_generation = 23;
    fill(campaign.frozen_v4_digest,
         sizeof(campaign.frozen_v4_digest), 0x31);
    fill(campaign.signed_manifest_digest,
         sizeof(campaign.signed_manifest_digest), 0x41);
    campaign.root_campaign_operation_id = transportRequest(0x51);

    Role1MigrationTransportPreFreezeIntent intent = {};
    intent.expected_frozen_campaign = campaign;
    intent.expected_old_v4_generation =
        campaign.frozen_v4_generation - 1U;
    fill(intent.expected_old_v4_digest,
         sizeof(intent.expected_old_v4_digest), 0x61);
    intent.initial_attempt_operation_id = transportRequest(0x71);
    intent.initial_session_serial = campaign.frozen_v4_generation;
    intent.frozen_v4_receive_floor = 301;
    intent.migration_open_sequence = intent.frozen_v4_receive_floor;
    intent.reserved_transmit_begin = 501;
    intent.reserved_transmit_end = intent.reserved_transmit_begin +
        kRole1MigrationTransportReservedTransmitSequences;
    if (journal.preparePreFreezeIntent(storage, intent, record) !=
            Role1MigrationTransportStatus::Ok) {
        return false;
    }
    Role1MigrationTransportPreparation preparation = {};
    preparation.campaign = campaign;
    preparation.initial_attempt_operation_id =
        intent.initial_attempt_operation_id;
    preparation.initial_session_serial = intent.initial_session_serial;
    preparation.frozen_v4_receive_floor = intent.frozen_v4_receive_floor;
    preparation.migration_open_sequence = intent.migration_open_sequence;
    preparation.reserved_transmit_begin = intent.reserved_transmit_begin;
    preparation.reserved_transmit_end = intent.reserved_transmit_end;
    Role1MigrationTransportAttemptAdmission admission = {};
    const bool ok = journal.finalizePreparedCampaign(
            storage, intent, preparation, record, admission) ==
        Role1MigrationTransportStatus::Ok;
    if (ok && retained_store != nullptr) *retained_store = storage;
    return ok;
}

bool bytesAllZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool testCanonicalTransportSnapshotEqualityRejectsTuplePreservingDrift() {
    Role1MigrationTransportRecord snapshot = {};
    CHECK(makePreparedTransportRecord(snapshot));
    uint8_t workspace[kRole1MigrationTransportSnapshotComparisonBytes];
    memset(workspace, 0xA5, sizeof(workspace));
    CHECK(role1MigrationTransportSnapshotsExact(
        snapshot, snapshot, workspace, sizeof(workspace)));
    CHECK(bytesAllZero(workspace, sizeof(workspace)));

    Role1MigrationTransportRecord attempt_drift = snapshot;
    attempt_drift.attempt_operation_id.bytes[0] ^= 0x80U;
    attempt_drift.attempt_operation_history[0] =
        attempt_drift.attempt_operation_id;
    CHECK_EQ(encodeRole1MigrationTransportRecord(
                 attempt_drift, workspace),
             Role1MigrationTransportStatus::Ok);
    memset(workspace, 0xA5, sizeof(workspace));
    CHECK(!role1MigrationTransportSnapshotsExact(
        snapshot, attempt_drift, workspace, sizeof(workspace)));

    Role1MigrationTransportRecord cursor_drift = snapshot;
    cursor_drift.rx_replay_floor += 10U;
    cursor_drift.rx_cursor = cursor_drift.rx_replay_floor + 1U;
    cursor_drift.rx_high_watermark = cursor_drift.rx_cursor;
    CHECK_EQ(encodeRole1MigrationTransportRecord(cursor_drift, workspace),
             Role1MigrationTransportStatus::Ok);
    memset(workspace, 0xA5, sizeof(workspace));
    CHECK(!role1MigrationTransportSnapshotsExact(
        snapshot, cursor_drift, workspace, sizeof(workspace)));

    Role1MigrationTransportRecord reservation_drift = snapshot;
    reservation_drift.tx_reservation_begin += 100U;
    reservation_drift.tx_next_sequence =
        reservation_drift.tx_reservation_begin;
    reservation_drift.tx_reserved_end =
        reservation_drift.tx_reservation_begin +
        kRole1MigrationTransportReservedTransmitSequences;
    reservation_drift.tx_reserved_high_watermark =
        reservation_drift.tx_reserved_end;
    CHECK_EQ(encodeRole1MigrationTransportRecord(
                 reservation_drift, workspace),
             Role1MigrationTransportStatus::Ok);
    memset(workspace, 0xA5, sizeof(workspace));
    CHECK(!role1MigrationTransportSnapshotsExact(
        snapshot, reservation_drift, workspace, sizeof(workspace)));

    Role1MigrationTransportRecord anchor_drift = snapshot;
    anchor_drift.pre_freeze_old_v4_digest[0] ^= 0x80U;
    CHECK_EQ(encodeRole1MigrationTransportRecord(anchor_drift, workspace),
             Role1MigrationTransportStatus::Ok);
    memset(workspace, 0xA5, sizeof(workspace));
    CHECK(!role1MigrationTransportSnapshotsExact(
        snapshot, anchor_drift, workspace, sizeof(workspace)));
    CHECK(bytesAllZero(workspace, sizeof(workspace)));

    uint8_t short_workspace[
        kRole1MigrationTransportSnapshotComparisonBytes - 1U];
    memset(short_workspace, 0xA5, sizeof(short_workspace));
    CHECK(!role1MigrationTransportSnapshotsExact(
        snapshot, snapshot, short_workspace, sizeof(short_workspace)));
    CHECK(bytesAllZero(short_workspace, sizeof(short_workspace)));
    return true;
}

bool testCanonicalFreshAttemptTransitionBindsOnlyJournalSuccessor() {
    SnapshotTransportStore storage;
    Role1MigrationTransportRecord loaded = {};
    CHECK(makePreparedTransportRecord(loaded, &storage));
    Role1MigrationTransportJournalWorkingSet working;
    AtomicRole1MigrationTransportJournal journal(working);
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(journal.load(storage, loaded, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.recoverAfterBoot(storage, loaded, decision),
             Role1MigrationTransportStatus::Ok);
    const Role1MigrationTransportRecord predecessor = loaded;
    const rangelink::core::RequestId operation = transportRequest(0x91);
    const uint64_t session = predecessor.session_serial + 1U;
    const uint64_t hello_sequence = predecessor.rx_cursor;
    Role1MigrationTransportAttemptAdmission admission = {};
    CHECK_EQ(journal.beginFreshAttempt(
                 storage, predecessor.campaign, operation, session,
                 hello_sequence, loaded, admission),
             Role1MigrationTransportStatus::Ok);

    Role1MigrationTransportRecord expected = {};
    uint8_t workspace[kRole1MigrationTransportSnapshotComparisonBytes];
    memset(workspace, 0xA5, sizeof(workspace));
    CHECK(role1MigrationFreshAttemptTransitionExact(
        predecessor, loaded, operation, session, hello_sequence,
        expected, workspace, sizeof(workspace)));
    CHECK(bytesAllZero(workspace, sizeof(workspace)));
    CHECK(role1MigrationTransportSnapshotsExact(
        loaded, expected, workspace, sizeof(workspace)));

    const auto reject_drift = [&](Role1MigrationTransportRecord candidate) {
        Role1MigrationTransportRecord scratch = {};
        memset(workspace, 0xA5, sizeof(workspace));
        const bool accepted = role1MigrationFreshAttemptTransitionExact(
            predecessor, candidate, operation, session, hello_sequence,
            scratch, workspace, sizeof(workspace));
        return !accepted && bytesAllZero(workspace, sizeof(workspace)) &&
            bytesAllZero(reinterpret_cast<const uint8_t *>(&scratch),
                         sizeof(scratch));
    };

    Role1MigrationTransportRecord campaign_drift = loaded;
    campaign_drift.campaign.frozen_v4_digest[0] ^= 0x80U;
    CHECK(reject_drift(campaign_drift));
    Role1MigrationTransportRecord attempt_drift = loaded;
    ++attempt_drift.attempt_serial;
    CHECK(reject_drift(attempt_drift));
    Role1MigrationTransportRecord cursor_drift = loaded;
    ++cursor_drift.rx_high_watermark;
    CHECK(reject_drift(cursor_drift));
    Role1MigrationTransportRecord reservation_drift = loaded;
    ++reservation_drift.tx_next_sequence;
    CHECK(reject_drift(reservation_drift));
    Role1MigrationTransportRecord anchor_drift = loaded;
    anchor_drift.pre_freeze_old_v4_digest[0] ^= 0x40U;
    CHECK(reject_drift(anchor_drift));

    Role1MigrationTransportRecord scratch = {};
    CHECK(!role1MigrationFreshAttemptTransitionExact(
        predecessor, loaded,
        predecessor.attempt_operation_history[0], session,
        hello_sequence, scratch, workspace, sizeof(workspace)));
    CHECK(!role1MigrationFreshAttemptTransitionExact(
        predecessor, loaded, operation, predecessor.session_serial,
        hello_sequence, scratch, workspace, sizeof(workspace)));
    return true;
}

bool hashBytes(const uint8_t *bytes, size_t length, uint8_t output[32]) {
    const ByteSpan span = {bytes, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

bool signManifest(OtaManifestV2 &manifest, const uint8_t private_key[32]) {
    static const uint8_t domain[] =
        "RangeLink-v2/ota-manifest-v2-signature";
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, tbs) != OtaStatus::Ok) return false;
    const ByteSpan spans[] = {
        {domain, sizeof(domain) - 1U}, {tbs, sizeof(tbs)}};
    const bool ok = CryptoProvider::p256SignRawLowS(
        private_key, spans, 2, manifest.signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return ok;
}

OtaImageCapabilityBinding compatibilityCapability(uint32_t length) {
    OtaImageCapabilityBinding capability = {};
    memcpy(capability.product_id, kRangeLinkOtaProductId, 16);
    capability.role = OtaImageRole::CompatibilityOperational;
    capability.reader_abi = kRangeLinkOtaReaderAbi;
    capability.writer_schema = kPersistentSchemaVersionV4;
    capability.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    capability.journal_abi = kRangeLinkOtaJournalAbi;
    capability.authority_abi = kRangeLinkMigrationAuthorityAbi;
    capability.verified_image_length = length;
    return capability;
}

OtaImageContract compatibilityContract(
    OtaImageSlot slot,
    uint64_t software_version,
    uint8_t digest_seed,
    uint32_t image_size
) {
    OtaImageContract contract = {};
    memcpy(contract.product_id, kRangeLinkOtaProductId, 16);
    contract.role = OtaImageRole::CompatibilityOperational;
    contract.reader_abi = kRangeLinkOtaReaderAbi;
    contract.writer_schema = kPersistentSchemaVersionV4;
    contract.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    contract.journal_abi = kRangeLinkOtaJournalAbi;
    contract.authority_abi = kRangeLinkMigrationAuthorityAbi;
    if (!canonicalOtaPartitionIdentity(slot, contract.partition)) {
        return OtaImageContract{};
    }
    contract.image_size = image_size;
    contract.verified_image_length = image_size;
    contract.software_version = software_version;
    contract.secure_version = 5;
    fill(contract.image_digest, sizeof(contract.image_digest), digest_seed);
    return contract;
}

struct InstallerFixture {
    std::vector<uint8_t> image;
    OtaImageDescriptor descriptor = {};
    Role1RescueInstallPlan plan = {};
};

bool makeInstallerFixture(InstallerFixture &fixture) {
    fixture = InstallerFixture{};
    fixture.descriptor.role = OtaImageRole::V5RescueMigrator;
    fixture.descriptor.reader_abi = kRangeLinkOtaReaderAbi;
    fixture.descriptor.writer_schema = kPersistentSchemaVersionV4;
    fixture.descriptor.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    fixture.descriptor.journal_abi = kRangeLinkOtaJournalAbi;
    fixture.descriptor.authority_abi = kRangeLinkMigrationAuthorityAbi;
    fixture.descriptor.software_version = 11;
    fixture.descriptor.secure_version = 5;
    memcpy(fixture.descriptor.product_id, kRangeLinkOtaProductId, 16);
    uint8_t descriptor[kOtaImageDescriptorBytes] = {};
    CHECK_EQ(encodeOtaImageDescriptor(fixture.descriptor, descriptor),
             OtaImageDescriptorStatus::Ok);
    fixture.image.assign(512, 0xA5);
    memcpy(fixture.image.data() + 96, descriptor, sizeof(descriptor));

    Role1RescueInstallPlan &plan = fixture.plan;
    OtaManifestV2 &manifest = plan.signed_manifest;
    memcpy(manifest.product_id.bytes, kRangeLinkOtaProductId, 16);
    manifest.software_version = 11;
    manifest.secure_version = 5;
    manifest.target_partition = OtaPartition::Ota1;
    manifest.production_profile = true;
    manifest.image_role = OtaImageRole::V5RescueMigrator;
    manifest.target_partition_address = kCanonicalOta1Address;
    manifest.target_partition_size = kCanonicalOtaPartitionBytes;
    manifest.image_size = static_cast<uint32_t>(fixture.image.size());
    manifest.verified_image_length = manifest.image_size;
    CHECK(hashBytes(fixture.image.data(), fixture.image.size(),
                    manifest.image_digest));
    manifest.reader_abi = kRangeLinkOtaReaderAbi;
    manifest.writer_schema = kPersistentSchemaVersionV4;
    manifest.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    manifest.journal_abi = kRangeLinkOtaJournalAbi;
    manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;

    uint8_t private_key[32] = {};
    uint8_t public_key[65] = {};
    CHECK_EQ(CryptoProvider::generateP256KeyPair(private_key, public_key),
             CryptoStatus::Ok);
    CHECK(signManifest(manifest, private_key));
    CryptoProvider::secureZero(private_key, sizeof(private_key));

    OtaV2VerificationContext &context = plan.verification_context;
    fill(context.base.board_id.bytes,
         sizeof(context.base.board_id.bytes), 0x21);
    memcpy(context.base.product_id.bytes, kRangeLinkOtaProductId, 16);
    memcpy(context.base.ota_public_key, public_key, sizeof(public_key));
    CryptoProvider::secureZero(public_key, sizeof(public_key));
    context.base.installed_software_version = 10;
    context.base.minimum_secure_version = 5;
    context.base.inactive_partition = OtaPartition::Ota1;
    context.base.ota_key_provisioned = true;
    context.inactive_partition_address = kCanonicalOta1Address;
    context.inactive_partition_size = kCanonicalOtaPartitionBytes;
    context.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::V5RescueMigrator);
    context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
    context.required_journal_abi = kRangeLinkOtaJournalAbi;
    context.required_authority_abi = kRangeLinkMigrationAuthorityAbi;

    plan.compatibility_source = compatibilityContract(
        OtaImageSlot::Ota0, 10, 0x31, 448);
    plan.source_minimum_secure_version = 5;
    plan.persistent_state_generation = 7;
    plan.persistent_state_installed_software_version = 10;
    fill(plan.persistent_state_digest,
         sizeof(plan.persistent_state_digest), 0x41);
    return true;
}

class FakeRole1Platform final : public Role1RescueInstallerPlatformOps {
public:
    OtaPartitionIdentity running = {
        OtaImageSlot::Ota0, kCanonicalOta0Address,
        kCanonicalOtaPartitionBytes};
    OtaPartitionIdentity target = {};
    std::vector<uint8_t> flashed;
    OtaImageDescriptor descriptor = {};
    size_t descriptor_count = 1;
    bool active = false;
    bool reserved = false;
    bool armed = false;
    bool fail_begin = false;
    bool fail_reserve = false;
    bool fail_write = false;
    bool fail_finish = false;
    bool fail_readback = false;
    bool corrupt_readback = false;
    size_t observe_calls = 0;
    size_t begin_calls = 0;
    size_t write_calls = 0;
    size_t finish_calls = 0;
    size_t readback_calls = 0;
    size_t abort_calls = 0;

    bool observeRunningPartition(OtaPartitionIdentity &output) override {
        ++observe_calls;
        output = running;
        return true;
    }

    bool reserveFlash(
        const OtaPartitionIdentity &next,
        uint32_t
    ) override {
        if (fail_reserve || reserved || active) return false;
        target = next;
        reserved = true;
        return true;
    }

    bool beginFlash(
        const OtaPartitionIdentity &next,
        uint32_t exact_image_length
    ) override {
        ++begin_calls;
        if (fail_begin || active || !reserved) return false;
        target = next;
        flashed.clear();
        flashed.reserve(exact_image_length);
        active = true;
        return true;
    }

    bool armFlashMutation(const OtaPartitionIdentity &source) override {
        if (!active || armed || source.slot != running.slot) return false;
        armed = true;
        return true;
    }

    bool writeFlash(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) override {
        ++write_calls;
        if (fail_write || !active || !armed || offset != flashed.size()) {
            return false;
        }
        flashed.insert(flashed.end(), bytes, bytes + length);
        return true;
    }

    bool finishFlash(uint8_t streaming_sha256[32]) override {
        ++finish_calls;
        if (fail_finish || !active) return false;
        active = false;
        reserved = false;
        armed = false;
        return hashBytes(flashed.data(), flashed.size(), streaming_sha256);
    }

    void abortFlash() override {
        ++abort_calls;
        active = false;
        reserved = false;
        armed = false;
    }

    bool fullReadback(
        const OtaPartitionIdentity &requested,
        uint32_t exact_image_length,
        Role1RescueFullReadbackEvidence &output
    ) override {
        ++readback_calls;
        memset(&output, 0, sizeof(output));
        if (fail_readback || requested.slot != target.slot ||
            flashed.size() != exact_image_length) {
            return false;
        }
        output.partition = requested;
        output.image_length = exact_image_length;
        if (!hashBytes(flashed.data(), flashed.size(), output.image_sha256)) {
            return false;
        }
        if (corrupt_readback) output.image_sha256[0] ^= 1U;
        output.descriptor = descriptor;
        output.valid_descriptor_count = descriptor_count;
        return true;
    }
};

bool testDormantOwnerDoesNotMutateWithoutAuthenticatedCaller() {
    FakeRole1Platform platform;
    {
        ProductionRole1MigrationPlanOwner owner(platform);
        CHECK(!owner.hasVerifiedInstalledRescue());
        CHECK_EQ(platform.observe_calls, 0U);
        CHECK_EQ(platform.begin_calls, 0U);
        CHECK_EQ(platform.write_calls, 0U);
        CHECK_EQ(platform.finish_calls, 0U);
        CHECK_EQ(platform.readback_calls, 0U);
        CHECK_EQ(platform.abort_calls, 0U);
    }
    // Destruction also remains inert when no authenticated delivery facade
    // has started a flash transaction.
    CHECK_EQ(platform.abort_calls, 0U);
    CHECK(platform.flashed.empty());
    return true;
}

bool testSignedRole2InstallAndRecovery() {
    InstallerFixture fixture;
    CHECK(makeInstallerFixture(fixture));
    FakeRole1Platform platform;
    platform.descriptor = fixture.descriptor;
    ProductionRole1RescueInstaller installer(platform);
    CHECK_EQ(installer.prepare(fixture.plan),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(installer.bindTargetWriteIntentForTesting());
    CHECK_EQ(installer.beginPreparedFlash(),
             PlatformRole1RescueInstallerStatus::Ok);
    // Mutating caller-owned fields after begin must not alter the installer
    // snapshot or the exact transaction derived from it.
    fixture.plan.signed_manifest.image_digest[0] ^= 1U;
    fixture.plan.compatibility_source.partition.slot = OtaImageSlot::Ota1;
    CHECK_EQ(installer.write(0, fixture.image.data(), 211),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK_EQ(installer.write(211, fixture.image.data() + 211,
                             fixture.image.size() - 211),
             PlatformRole1RescueInstallerStatus::Ok);
    VerifiedRole1RescueInstall evidence;
    CHECK_EQ(installer.finishAndReadback(evidence),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(evidence.valid());

    InstallerFixture recovered_fixture;
    CHECK(makeInstallerFixture(recovered_fixture));
    FakeRole1Platform recovered_platform;
    recovered_platform.descriptor = recovered_fixture.descriptor;
    recovered_platform.target = {
        OtaImageSlot::Ota1, kCanonicalOta1Address,
        kCanonicalOtaPartitionBytes};
    recovered_platform.flashed = recovered_fixture.image;
    ProductionRole1RescueInstaller recovered(recovered_platform);
    VerifiedRole1RescueInstall recovered_evidence;
    CHECK_EQ(recovered.prepare(recovered_fixture.plan),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(recovered.bindTargetWriteIntentForTesting());
    CHECK_EQ(recovered.recoverPreparedFromFullReadback(recovered_evidence),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(recovered_evidence.valid());

    InstallerFixture replacement_fixture;
    CHECK(makeInstallerFixture(replacement_fixture));
    FakeRole1Platform replacement_platform;
    replacement_platform.descriptor = replacement_fixture.descriptor;
    replacement_platform.target = {
        OtaImageSlot::Ota1, kCanonicalOta1Address,
        kCanonicalOtaPartitionBytes};
    replacement_platform.flashed.assign(
        replacement_fixture.image.size(), 0xEE);
    ProductionRole1RescueInstaller replacement(replacement_platform);
    VerifiedRole1RescueInstall replacement_evidence;
    CHECK_EQ(replacement.prepare(replacement_fixture.plan),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(replacement.bindTargetWriteIntentForTesting());
    CHECK_EQ(replacement.recoverPreparedFromFullReadback(
                 replacement_evidence),
             PlatformRole1RescueInstallerStatus::DigestMismatch);
    CHECK(replacement_platform.reserved);
    CHECK_EQ(replacement.beginPreparedFlash(),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK_EQ(replacement.write(
                 0, replacement_fixture.image.data(),
                 replacement_fixture.image.size()),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK_EQ(replacement.finishAndReadback(replacement_evidence),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(replacement_evidence.valid());

    InstallerFixture retry_fixture;
    CHECK(makeInstallerFixture(retry_fixture));
    FakeRole1Platform retry_platform;
    retry_platform.descriptor = retry_fixture.descriptor;
    retry_platform.target = {
        OtaImageSlot::Ota1, kCanonicalOta1Address,
        kCanonicalOtaPartitionBytes};
    retry_platform.flashed = retry_fixture.image;
    ProductionRole1RescueInstaller retry(retry_platform);
    VerifiedRole1RescueInstall retry_evidence;
    CHECK_EQ(retry.prepare(retry_fixture.plan),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(retry.bindTargetWriteIntentForTesting(true));
    CHECK(retry.requiresOffsetZeroRewrite());
    CHECK_EQ(retry.recoverPreparedFromFullReadback(retry_evidence),
             PlatformRole1RescueInstallerStatus::InvalidState);
    CHECK_EQ(retry_platform.readback_calls, 0U);
    CHECK_EQ(retry.beginPreparedFlash(),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(retry_platform.flashed.empty());
    return true;
}

bool testInstallerFaultsFailClosed() {
    InstallerFixture fixture;
    CHECK(makeInstallerFixture(fixture));
    FakeRole1Platform platform;
    platform.descriptor = fixture.descriptor;
    ProductionRole1RescueInstaller installer(platform);
    CHECK_EQ(installer.prepare(fixture.plan),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(installer.bindTargetWriteIntentForTesting());
    CHECK_EQ(installer.beginPreparedFlash(),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK_EQ(installer.write(0, fixture.image.data(), fixture.image.size()),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK_EQ(installer.write(
                 static_cast<uint32_t>(fixture.image.size()),
                 fixture.image.data(), 1),
             PlatformRole1RescueInstallerStatus::ExtraBytes);
    CHECK(platform.abort_calls == 1);

    FakeRole1Platform descriptor_platform;
    descriptor_platform.descriptor = fixture.descriptor;
    descriptor_platform.descriptor_count = 2;
    ProductionRole1RescueInstaller descriptor_installer(
        descriptor_platform);
    CHECK_EQ(descriptor_installer.prepare(fixture.plan),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(descriptor_installer.bindTargetWriteIntentForTesting());
    CHECK_EQ(descriptor_installer.beginPreparedFlash(),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK_EQ(descriptor_installer.write(
                 0, fixture.image.data(), fixture.image.size()),
             PlatformRole1RescueInstallerStatus::Ok);
    VerifiedRole1RescueInstall evidence;
    CHECK_EQ(descriptor_installer.finishAndReadback(evidence),
             PlatformRole1RescueInstallerStatus::DescriptorMismatch);
    CHECK(!evidence.valid());

    Role1RescueInstallPlan wrong_role = fixture.plan;
    wrong_role.signed_manifest.image_role = OtaImageRole::V5Operational;
    FakeRole1Platform role_platform;
    ProductionRole1RescueInstaller role_installer(role_platform);
    CHECK_EQ(role_installer.prepare(wrong_role),
             PlatformRole1RescueInstallerStatus::PolicyRejected);
    CHECK(role_platform.flashed.empty());

    FakeRole1Platform reserve_platform;
    reserve_platform.fail_reserve = true;
    ProductionRole1RescueInstaller reserve_installer(reserve_platform);
    CHECK_EQ(reserve_installer.prepare(fixture.plan),
             PlatformRole1RescueInstallerStatus::ResourceLimit);
    CHECK(!reserve_platform.reserved);
    CHECK(!reserve_platform.active);
    CHECK_EQ(reserve_platform.begin_calls, 0U);
    CHECK_EQ(reserve_platform.write_calls, 0U);
    return true;
}

bool testProductionOwnerArtifactEntry() {
    InstallerFixture fixture;
    CHECK(makeInstallerFixture(fixture));
    FakeRole1Platform platform;
    platform.descriptor = fixture.descriptor;
    ProductionRole1MigrationPlanOwner owner(platform);
    CHECK_EQ(owner.prepareSignedRescueArtifact(fixture.plan),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(owner.bindRescueTargetWriteIntentForTesting());
    CHECK_EQ(owner.beginSignedRescueArtifact(),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK_EQ(owner.writeSignedRescueArtifact(
                 0, fixture.image.data(), fixture.image.size()),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK_EQ(owner.finishSignedRescueArtifact(),
             PlatformRole1RescueInstallerStatus::Ok);
    CHECK(owner.hasVerifiedInstalledRescue());
    CHECK_EQ(owner.prepareSignedRescueArtifact(fixture.plan),
             PlatformRole1RescueInstallerStatus::InvalidState);
    owner.abortArtifactDelivery();
    CHECK(!owner.hasVerifiedInstalledRescue());
    return true;
}

struct CheckpointFixture {
    MigrationAuthorityRecord authority = {};
    MigrationAuthorityMetadata metadata = {};
    OtaTerminalReceipt receipt = {};
};

bool makeCheckpointFixture(CheckpointFixture &fixture, uint8_t seed) {
    fixture = CheckpointFixture{};
    fixture.authority.record_generation = 3;
    fixture.authority.phase = MigrationPhase::ShadowValidated;
    fixture.authority.board_epoch = 9;
    fill(fixture.authority.board_id, 16, seed);
    fixture.authority.source.storage_generation = 7;
    fill(fixture.authority.source.image_sha256, 32,
         static_cast<uint8_t>(seed + 1U));
    fixture.authority.primary_image.software_version = 10;
    fixture.authority.primary_ota.generation = 12;
    fixture.authority.primary_ota.phase = MigrationBoundOtaPhase::Confirmed;
    fill(fixture.authority.primary_ota.transaction_digest, 32,
         static_cast<uint8_t>(seed + 2U));
    fixture.metadata.slot = 0;
    fixture.metadata.record_generation = fixture.authority.record_generation;
    fixture.metadata.phase = fixture.authority.phase;
    fill(fixture.metadata.image_sha256, 32,
         static_cast<uint8_t>(seed + 3U));

    OtaTerminalReceipt &receipt = fixture.receipt;
    receipt.journal_generation = fixture.authority.primary_ota.generation;
    receipt.phase = OtaJournalPhase::Confirmed;
    receipt.transaction_kind = OtaTransactionKind::CompatibilityUpdate;
    memcpy(receipt.transaction_digest,
           fixture.authority.primary_ota.transaction_digest, 32);
    memcpy(receipt.board_id, fixture.authority.board_id, 16);
    CHECK(canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, receipt.source.partition));
    CHECK(canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, receipt.target.partition));
    receipt.running_partition = receipt.target.partition;
    receipt.boot_partition = receipt.target.partition;
    receipt.hardware_secure_floor_observed = true;
    receipt.hardware_secure_floor = 5;
    receipt.source.capability = compatibilityCapability(448);
    receipt.source.image_size = 448;
    fill(receipt.source.image_digest, 32,
         static_cast<uint8_t>(seed + 4U));
    receipt.source.software_version = 9;
    receipt.source.secure_version = 5;
    receipt.source.state = OtaTerminalImageState::Valid;
    receipt.target.capability = compatibilityCapability(480);
    receipt.target.image_size = 480;
    fill(receipt.target.image_digest, 32,
         static_cast<uint8_t>(seed + 5U));
    receipt.target.software_version = 10;
    receipt.target.secure_version = 5;
    receipt.target.state = OtaTerminalImageState::Valid;
    receipt.protected_state = OtaObservedProtectedRootState::Loaded;
    receipt.board_identity_provisioned = true;
    receipt.persistent_state_generation =
        fixture.authority.source.storage_generation;
    memcpy(receipt.persistent_state_digest,
           fixture.authority.source.image_sha256, 32);
    receipt.persistent_installed_software_version = 10;
    receipt.persistent_minimum_secure_version = 5;
    receipt.ota_pending_confirmation = false;
    return true;
}

class CheckpointMemoryStore final
    : public Role1CompatibilityCheckpointBlobStore {
public:
    uint8_t images[2][kRole1CompatibilityCheckpointBytes] = {};
    size_t lengths[2] = {};
    bool present[2] = {};
    size_t read_calls[2] = {};
    size_t truncate_on_read_call[2] = {};
    size_t truncated_read_length[2] = {};
    size_t write_calls = 0;
    size_t fail_write_call = 0;
    AtomicRole1CompatibilityCheckpointStore *reentrant_owner = nullptr;
    Role1CompatibilityCheckpointStatus reentrant_status =
        Role1CompatibilityCheckpointStatus::Ok;

    Role1CompatibilityCheckpointStorageStatus readCheckpointSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr) {
            return Role1CompatibilityCheckpointStorageStatus::IoFailure;
        }
        if (!present[slot]) {
            return Role1CompatibilityCheckpointStorageStatus::NotFound;
        }
        if (lengths[slot] > capacity) {
            return Role1CompatibilityCheckpointStorageStatus::ResourceLimit;
        }
        ++read_calls[slot];
        size_t returned_length = lengths[slot];
        if (truncate_on_read_call[slot] == read_calls[slot] &&
            truncated_read_length[slot] < returned_length) {
            returned_length = truncated_read_length[slot];
        }
        memcpy(output, images[slot], returned_length);
        length = returned_length;
        return Role1CompatibilityCheckpointStorageStatus::Ok;
    }

    Role1CompatibilityCheckpointStorageStatus writeCheckpointSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (reentrant_owner != nullptr) {
            AtomicRole1CompatibilityCheckpointStore *owner = reentrant_owner;
            reentrant_owner = nullptr;
            Role1CompatibilityCheckpointRecord record = {};
            Role1CompatibilityCheckpointMetadata metadata = {};
            reentrant_status = owner->load(*this, record, metadata);
        }
        if (write_calls == fail_write_call) {
            return Role1CompatibilityCheckpointStorageStatus::IoFailure;
        }
        if (slot > 1U || input == nullptr ||
            length != kRole1CompatibilityCheckpointBytes) {
            return Role1CompatibilityCheckpointStorageStatus::IoFailure;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        present[slot] = true;
        return Role1CompatibilityCheckpointStorageStatus::Ok;
    }
};

bool stageCheckpoint(
    CheckpointMemoryStore &storage,
    AtomicRole1CompatibilityCheckpointStore &checkpoint,
    const CheckpointFixture &fixture,
    Role1CompatibilityCheckpointRecord &record,
    Role1CompatibilityCheckpointMetadata &metadata
) {
    CHECK_EQ(checkpoint.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::Empty);
    CHECK_EQ(checkpoint.persistCompatibilityReceiptForTesting(
                 storage, fixture.authority, fixture.metadata,
                 fixture.receipt, record, metadata),
             Role1CompatibilityCheckpointStatus::Ok);
    return true;
}

bool testCheckpointCodecAndTamper() {
    CheckpointFixture fixture;
    CHECK(makeCheckpointFixture(fixture, 0x51));
    CheckpointMemoryStore storage;
    AtomicRole1CompatibilityCheckpointStore checkpoint;
    Role1CompatibilityCheckpointRecord record = {};
    Role1CompatibilityCheckpointMetadata metadata = {};
    CHECK(stageCheckpoint(storage, checkpoint, fixture, record, metadata));
    CHECK(storage.present[0] && storage.present[1]);
    CHECK(memcmp(storage.images[0], storage.images[1],
                 kRole1CompatibilityCheckpointBytes) == 0);
    Role1CompatibilityCheckpointRecord decoded = {};
    CHECK_EQ(decodeRole1CompatibilityCheckpoint(
                 storage.images[0], storage.lengths[0], decoded),
             Role1CompatibilityCheckpointStatus::Ok);
    CHECK_EQ(decoded.receipt.journal_generation,
             fixture.receipt.journal_generation);
    storage.images[1][200] ^= 1U;
    AtomicRole1CompatibilityCheckpointStore recovered;
    CHECK_EQ(recovered.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::RepairRequired);
    CHECK_EQ(recovered.repairRedundancy(storage),
             Role1CompatibilityCheckpointStatus::Ok);
    CHECK_EQ(recovered.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::Ok);
    return true;
}

bool testCheckpointSelectedRereadRejectsZeroTailTruncation() {
    CheckpointFixture fixture;
    CHECK(makeCheckpointFixture(fixture, 0x59));
    CheckpointMemoryStore storage;
    AtomicRole1CompatibilityCheckpointStore checkpoint;
    Role1CompatibilityCheckpointRecord record = {};
    Role1CompatibilityCheckpointMetadata metadata = {};
    CHECK(stageCheckpoint(storage, checkpoint, fixture, record, metadata));

    constexpr size_t kZeroTailBytes = 28U;
    constexpr size_t kTruncatedLength =
        kRole1CompatibilityCheckpointBytes - kZeroTailBytes;
    CHECK(bytesAllZero(
        storage.images[0] + kTruncatedLength, kZeroTailBytes));
    // load() reads slot 0 once while inspecting both slots and then reads the
    // selected slot again before use.  Return only the non-zero prefix on that
    // second read: because the destination is pre-zeroed, a full-buffer hash
    // alone is identical to the first inspection.
    storage.truncate_on_read_call[0] = storage.read_calls[0] + 2U;
    storage.truncated_read_length[0] = kTruncatedLength;
    AtomicRole1CompatibilityCheckpointStore recovered;
    CHECK_EQ(recovered.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::HashFailure);
    CHECK(recovered.quarantined());

    storage.truncate_on_read_call[0] = 0;
    AtomicRole1CompatibilityCheckpointStore intact;
    CHECK_EQ(intact.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::Ok);
    CHECK(!intact.quarantined());
    return true;
}

bool testCheckpointPowerCutsAndReentry() {
    CheckpointFixture fixture;
    CHECK(makeCheckpointFixture(fixture, 0x61));
    CheckpointMemoryStore storage;
    AtomicRole1CompatibilityCheckpointStore checkpoint;
    Role1CompatibilityCheckpointRecord record = {};
    Role1CompatibilityCheckpointMetadata metadata = {};
    CHECK_EQ(checkpoint.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::Empty);
    storage.fail_write_call = 2;
    CHECK_EQ(checkpoint.persistCompatibilityReceiptForTesting(
                 storage, fixture.authority, fixture.metadata,
                 fixture.receipt, record, metadata),
             Role1CompatibilityCheckpointStatus::IoFailure);
    AtomicRole1CompatibilityCheckpointStore rebooted;
    CHECK_EQ(rebooted.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::RepairRequired);
    CHECK_EQ(rebooted.repairRedundancy(storage),
             Role1CompatibilityCheckpointStatus::Ok);
    CHECK_EQ(rebooted.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::Ok);

    OtaJournalRecord journal = {};
    journal.schema_version = kOtaJournalSchemaVersion;
    journal.generation = fixture.receipt.journal_generation + 3U;
    journal.phase = OtaJournalPhase::ImageVerified;
    journal.transaction.kind = OtaTransactionKind::RescueValidation;
    fill(journal.transaction.transaction_digest, 32, 0x91);
    memcpy(journal.transaction.board_id, fixture.receipt.board_id, 16);
    journal.transaction.source_partition = fixture.receipt.target.partition;
    journal.transaction.target_partition = fixture.receipt.source.partition;
    journal.transaction.source_image_size = fixture.receipt.target.image_size;
    journal.transaction.target_image_size = 512;
    journal.transaction.source_software_version =
        fixture.receipt.target.software_version;
    journal.transaction.target_software_version = 11;
    journal.transaction.source_secure_version =
        fixture.receipt.target.secure_version;
    journal.transaction.source_minimum_secure_version =
        fixture.receipt.persistent_minimum_secure_version;
    journal.transaction.target_secure_version =
        fixture.receipt.target.secure_version;
    memcpy(journal.transaction.source_image_digest,
           fixture.receipt.target.image_digest, 32);
    fill(journal.transaction.target_image_digest, 32, 0xA1);
    journal.transaction.source_capability =
        fixture.receipt.target.capability;
    journal.transaction.target_capability =
        fixture.receipt.target.capability;
    journal.transaction.target_capability.role =
        OtaImageRole::V5RescueMigrator;
    journal.transaction.target_capability.readable_schema_mask |=
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    journal.transaction.persistent_state_generation =
        fixture.receipt.persistent_state_generation;
    journal.transaction.persistent_state_installed_software_version =
        fixture.receipt.persistent_installed_software_version;
    memcpy(journal.transaction.persistent_state_digest,
           fixture.receipt.persistent_state_digest, 32);
    memcpy(journal.transaction.target_persistent_state_digest,
           fixture.receipt.persistent_state_digest, 32);
    storage.write_calls = 0;
    storage.fail_write_call = 2;
    CHECK_EQ(rebooted.consumeAfterImageVerifiedForTesting(
                 storage, journal, journal.transaction.transaction_digest,
                 record, metadata),
             Role1CompatibilityCheckpointStatus::IoFailure);
    AtomicRole1CompatibilityCheckpointStore tombstone_reboot;
    CHECK_EQ(tombstone_reboot.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::RepairRequired);
    CHECK_EQ(record.state,
             Role1CompatibilityCheckpointState::Consumed);
    CHECK_EQ(tombstone_reboot.repairRedundancy(storage),
             Role1CompatibilityCheckpointStatus::Ok);
    CHECK_EQ(tombstone_reboot.load(storage, record, metadata),
             Role1CompatibilityCheckpointStatus::Empty);
    return true;
}

bool testCheckpointDivergenceGapAndReentrantWrite() {
    CheckpointFixture left_fixture;
    CheckpointFixture right_fixture;
    CHECK(makeCheckpointFixture(left_fixture, 0x71));
    CHECK(makeCheckpointFixture(right_fixture, 0x81));
    CheckpointMemoryStore left;
    CheckpointMemoryStore right;
    AtomicRole1CompatibilityCheckpointStore left_checkpoint;
    AtomicRole1CompatibilityCheckpointStore right_checkpoint;
    Role1CompatibilityCheckpointRecord record = {};
    Role1CompatibilityCheckpointMetadata metadata = {};
    CHECK(stageCheckpoint(
        left, left_checkpoint, left_fixture, record, metadata));
    CHECK(stageCheckpoint(
        right, right_checkpoint, right_fixture, record, metadata));
    memcpy(left.images[1], right.images[1], sizeof(left.images[1]));
    left.lengths[1] = right.lengths[1];
    left.present[1] = true;
    AtomicRole1CompatibilityCheckpointStore divergent;
    CHECK_EQ(divergent.load(left, record, metadata),
             Role1CompatibilityCheckpointStatus::DivergentSlots);
    CHECK(divergent.quarantined());

    CheckpointMemoryStore gap;
    AtomicRole1CompatibilityCheckpointStore gap_checkpoint;
    CHECK(stageCheckpoint(
        gap, gap_checkpoint, left_fixture, record, metadata));
    Role1CompatibilityCheckpointRecord generation_three = record;
    generation_three.generation = 3;
    CHECK_EQ(encodeRole1CompatibilityCheckpoint(
                 generation_three, gap.images[1]),
             Role1CompatibilityCheckpointStatus::Ok);
    gap.lengths[1] = kRole1CompatibilityCheckpointBytes;
    AtomicRole1CompatibilityCheckpointStore gap_reboot;
    CHECK_EQ(gap_reboot.load(gap, record, metadata),
             Role1CompatibilityCheckpointStatus::GenerationGap);

    CheckpointMemoryStore reentrant_storage;
    AtomicRole1CompatibilityCheckpointStore reentrant;
    CHECK_EQ(reentrant.load(reentrant_storage, record, metadata),
             Role1CompatibilityCheckpointStatus::Empty);
    reentrant_storage.reentrant_owner = &reentrant;
    CHECK_EQ(reentrant.persistCompatibilityReceiptForTesting(
                 reentrant_storage, left_fixture.authority,
                 left_fixture.metadata, left_fixture.receipt,
                 record, metadata),
             Role1CompatibilityCheckpointStatus::Ok);
    CHECK_EQ(reentrant_storage.reentrant_status,
             Role1CompatibilityCheckpointStatus::InvalidArgument);
    CHECK_EQ(reentrant.load(reentrant_storage, record, metadata),
             Role1CompatibilityCheckpointStatus::Ok);
    return true;
}

bool testRescueValidationBootBindingMatrix() {
    CheckpointFixture fixture;
    CHECK(makeCheckpointFixture(fixture, 0x91));
    CheckpointMemoryStore storage;
    AtomicRole1CompatibilityCheckpointStore checkpoint_store;
    Role1CompatibilityCheckpointRecord checkpoint = {};
    Role1CompatibilityCheckpointMetadata checkpoint_metadata = {};
    CHECK(stageCheckpoint(
        storage, checkpoint_store, fixture, checkpoint,
        checkpoint_metadata));

    OtaJournalRecord ota = {};
    ota.schema_version = kOtaJournalSchemaVersion;
    ota.generation = checkpoint.expected_none_generation + 1U;
    ota.phase = OtaJournalPhase::RescueValidationTargetWriteIntent;
    OtaJournalTransaction &tx = ota.transaction;
    tx.kind = OtaTransactionKind::RescueValidation;
    fill(tx.transaction_digest, sizeof(tx.transaction_digest), 0x31);
    memcpy(tx.board_id, checkpoint.board_id, sizeof(tx.board_id));
    tx.source_partition = fixture.receipt.target.partition;
    tx.target_partition = fixture.receipt.source.partition;
    tx.source_image_size = fixture.receipt.target.image_size;
    tx.target_image_size = 512;
    tx.source_software_version = fixture.receipt.target.software_version;
    tx.target_software_version = 11;
    tx.source_secure_version = fixture.receipt.target.secure_version;
    tx.source_minimum_secure_version =
        fixture.receipt.persistent_minimum_secure_version;
    tx.target_secure_version = fixture.receipt.target.secure_version;
    memcpy(tx.source_image_digest,
           fixture.receipt.target.image_digest, 32);
    fill(tx.target_image_digest, sizeof(tx.target_image_digest), 0x51);
    tx.source_capability = fixture.receipt.target.capability;
    tx.target_capability = fixture.receipt.target.capability;
    tx.target_capability.role = OtaImageRole::V5RescueMigrator;
    tx.target_capability.readable_schema_mask |=
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    tx.target_capability.verified_image_length = tx.target_image_size;
    tx.persistent_state_generation =
        fixture.receipt.persistent_state_generation;
    tx.persistent_state_installed_software_version =
        fixture.receipt.persistent_installed_software_version;
    memcpy(tx.persistent_state_digest,
           fixture.receipt.persistent_state_digest, 32);
    memcpy(tx.target_persistent_state_digest,
           fixture.receipt.persistent_state_digest, 32);
    CHECK_EQ(validateOtaJournalRecord(ota), OtaJournalStatus::Ok);

    Role1MigrationTransportRecord transport = {};
    transport.stage = Role1MigrationTransportStage::Prepared;
    memcpy(transport.campaign.board_id.bytes, checkpoint.board_id, 16);
    transport.campaign.board_epoch = checkpoint.board_epoch;
    fill(transport.campaign.pairing_credential_id.bytes, 16, 0x61);
    transport.campaign.credential_key_id = 3;
    transport.campaign.credential_generation = 4;
    transport.campaign.credential_epoch = 5;
    transport.campaign.frozen_v4_generation =
        checkpoint.source_storage_generation;
    memcpy(transport.campaign.frozen_v4_digest,
           checkpoint.source_image_sha256, 32);
    fill(transport.campaign.signed_manifest_digest, 32, 0x71);
    fill(transport.campaign.root_campaign_operation_id.bytes, 16, 0x81);

    V5LegacySourceIdentity live = {};
    live.schema = kPersistentSchemaVersionV4;
    live.storage_generation = checkpoint.source_storage_generation;
    live.board_epoch = checkpoint.board_epoch;
    live.encoded_length = kLegacyPersistentV4EncodedBytes;
    memcpy(live.image_sha256, checkpoint.source_image_sha256, 32);

    const auto classify = [&](Role1MigrationTransportStatus status,
                              Role1MigrationTransportStage stage) {
        Role1MigrationTransportRecord candidate = transport;
        candidate.stage = stage;
        return classifyRole1RescueValidationBootBinding(
            status, candidate, OtaJournalStatus::Ok, ota,
            Role1CompatibilityCheckpointStatus::Ok,
            checkpoint, checkpoint_metadata,
            MigrationAuthorityStatus::Ok, fixture.authority,
            fixture.metadata, live);
    };
    CHECK_EQ(classify(Role1MigrationTransportStatus::Ok,
                      Role1MigrationTransportStage::Prepared),
             Role1RescueValidationBootBindingStatus::StickyRetry);
    CHECK_EQ(classify(Role1MigrationTransportStatus::Ok,
                      Role1MigrationTransportStage::Accepted),
             Role1RescueValidationBootBindingStatus::StickyRetry);
    CHECK_EQ(classify(Role1MigrationTransportStatus::Ok,
                      Role1MigrationTransportStage::Frozen),
             Role1RescueValidationBootBindingStatus::StickyRetry);
    const Role1MigrationTransportStage impossible[] = {
        Role1MigrationTransportStage::PreFreezeIntent,
        Role1MigrationTransportStage::CompatibilityTerminal,
        Role1MigrationTransportStage::Completed,
        Role1MigrationTransportStage::Consumed,
        Role1MigrationTransportStage::Quarantined,
    };
    for (const Role1MigrationTransportStage stage : impossible) {
        CHECK_EQ(classify(Role1MigrationTransportStatus::Ok, stage),
                 Role1RescueValidationBootBindingStatus::Quarantined);
    }
    CHECK_EQ(classify(Role1MigrationTransportStatus::Empty,
                      Role1MigrationTransportStage::Prepared),
             Role1RescueValidationBootBindingStatus::RecoveryRequired);

    Role1MigrationTransportRecord mismatch = transport;
    mismatch.campaign.frozen_v4_digest[0] ^= 1U;
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, mismatch,
                 OtaJournalStatus::Ok, ota,
                 Role1CompatibilityCheckpointStatus::Ok,
                 checkpoint, checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, fixture.authority,
                 fixture.metadata, live),
             Role1RescueValidationBootBindingStatus::Quarantined);
    OtaJournalRecord none = {};
    initializeOtaJournalNone(none);
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, transport,
                 OtaJournalStatus::Ok, none,
                 Role1CompatibilityCheckpointStatus::Ok,
                 checkpoint, checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, fixture.authority,
                 fixture.metadata, live),
             Role1RescueValidationBootBindingStatus::NotApplicable);
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, transport,
                 OtaJournalStatus::Ok, ota,
                 Role1CompatibilityCheckpointStatus::ResourceLimit,
                 checkpoint, checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, fixture.authority,
                 fixture.metadata, live),
             Role1RescueValidationBootBindingStatus::ResourceLimit);

    V5LegacySourceIdentity wrong_source = live;
    wrong_source.image_sha256[0] ^= 0x80U;
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, transport,
                 OtaJournalStatus::Ok, ota,
                 Role1CompatibilityCheckpointStatus::Ok,
                 checkpoint, checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, fixture.authority,
                 fixture.metadata, wrong_source),
             Role1RescueValidationBootBindingStatus::Quarantined);
    Role1CompatibilityCheckpointRecord wrong_root = checkpoint;
    wrong_root.source_image_sha256[0] ^= 0x80U;
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, transport,
                 OtaJournalStatus::Ok, ota,
                 Role1CompatibilityCheckpointStatus::Ok,
                 wrong_root, checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, fixture.authority,
                 fixture.metadata, live),
             Role1RescueValidationBootBindingStatus::Quarantined);
    Role1CompatibilityCheckpointMetadata wrong_checkpoint_metadata =
        checkpoint_metadata;
    memset(wrong_checkpoint_metadata.image_sha256, 0,
           sizeof(wrong_checkpoint_metadata.image_sha256));
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, transport,
                 OtaJournalStatus::Ok, ota,
                 Role1CompatibilityCheckpointStatus::Ok,
                 checkpoint, wrong_checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, fixture.authority,
                 fixture.metadata, live),
             Role1RescueValidationBootBindingStatus::Quarantined);
    MigrationAuthorityRecord wrong_authority = fixture.authority;
    wrong_authority.board_id[0] ^= 0x80U;
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, transport,
                 OtaJournalStatus::Ok, ota,
                 Role1CompatibilityCheckpointStatus::Ok,
                 checkpoint, checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, wrong_authority,
                 fixture.metadata, live),
             Role1RescueValidationBootBindingStatus::Quarantined);
    OtaJournalRecord wrong_board = ota;
    wrong_board.transaction.board_id[0] ^= 0x80U;
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, transport,
                 OtaJournalStatus::Ok, wrong_board,
                 Role1CompatibilityCheckpointStatus::Ok,
                 checkpoint, checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, fixture.authority,
                 fixture.metadata, live),
             Role1RescueValidationBootBindingStatus::Quarantined);
    OtaJournalRecord wrong_transaction_root = ota;
    wrong_transaction_root.transaction.persistent_state_digest[0] ^= 0x80U;
    CHECK_EQ(classifyRole1RescueValidationBootBinding(
                 Role1MigrationTransportStatus::Ok, transport,
                 OtaJournalStatus::Ok, wrong_transaction_root,
                 Role1CompatibilityCheckpointStatus::Ok,
                 checkpoint, checkpoint_metadata,
                 MigrationAuthorityStatus::Ok, fixture.authority,
                 fixture.metadata, live),
             Role1RescueValidationBootBindingStatus::Quarantined);
    return true;
}

MigrationRescueIdentity migrationImage(
    uint8_t slot,
    uint8_t digest_seed,
    uint64_t software_version
) {
    MigrationRescueIdentity image = {};
    image.partition_type = kMigrationAppPartitionType;
    image.partition_subtype = slot == 0U
        ? kMigrationOta0PartitionSubtype : kMigrationOta1PartitionSubtype;
    image.reader_abi = kMigrationV5ReaderAbi;
    image.partition_address = slot == 0U
        ? kMigrationOta0PartitionAddress : kMigrationOta1PartitionAddress;
    image.partition_size = kMigrationOperationalPartitionBytes;
    image.image_length = 512;
    image.secure_version = 7;
    image.software_version = software_version;
    fill(image.image_sha256, sizeof(image.image_sha256), digest_seed);
    return image;
}

MigrationOtaJournalIdentity boundOta(
    uint64_t generation,
    MigrationBoundOtaPhase phase,
    uint8_t seed
) {
    MigrationOtaJournalIdentity identity = {};
    identity.generation = generation;
    identity.phase = phase;
    fill(identity.transaction_digest,
         sizeof(identity.transaction_digest), seed);
    return identity;
}

V5CapsuleReference capsuleReference(
    const V5CapsuleMetadata &capsule,
    uint8_t slot
) {
    V5CapsuleReference reference = {};
    reference.slot = slot;
    reference.capsule_generation = capsule.capsule_generation;
    reference.payload_storage_generation =
        capsule.payload_storage_generation;
    reference.encoded_length = capsule.encoded_length;
    reference.activation_id = capsule.activation_id;
    memcpy(reference.image_sha256, capsule.image_sha256,
           sizeof(reference.image_sha256));
    return reference;
}

OtaImageContract contractForMigrationImage(
    const MigrationRescueIdentity &image,
    OtaImageRole role
) {
    OtaImageContract contract = {};
    memcpy(contract.product_id, kRangeLinkOtaProductId,
           sizeof(contract.product_id));
    contract.role = role;
    contract.reader_abi = kRangeLinkOtaReaderAbi;
    contract.writer_schema = role == OtaImageRole::V5Operational
        ? kOtaV5StateSchemaVersion : kPersistentSchemaVersionV4;
    contract.readable_schema_mask = role == OtaImageRole::V5Operational
        ? otaReadableSchemaBit(kPersistentSchemaVersionV4) |
              otaReadableSchemaBit(kOtaV5StateSchemaVersion)
        : otaReadableSchemaBit(kPersistentSchemaVersionV3) |
              otaReadableSchemaBit(kPersistentSchemaVersionV4) |
              otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    contract.journal_abi = kRangeLinkOtaJournalAbi;
    contract.authority_abi = kRangeLinkMigrationAuthorityAbi;
    contract.partition.slot = image.partition_subtype ==
            kMigrationOta0PartitionSubtype
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    contract.partition.address = image.partition_address;
    contract.partition.size = image.partition_size;
    contract.image_size = image.image_length;
    contract.verified_image_length = image.image_length;
    contract.software_version = image.software_version;
    contract.secure_version = image.secure_version;
    memcpy(contract.image_digest, image.image_sha256,
           sizeof(contract.image_digest));
    return contract;
}

class Role1AuthorityMemoryStore final : public MigrationAuthorityBlobStore {
public:
    uint8_t images[2][kMigrationAuthorityRecordBytes] = {};
    size_t lengths[2] = {};
    size_t write_calls = 0;
    size_t tear_on_write_call = 0;
    size_t fail_readback_on_write_call = 0;
    int pending_failed_read_slot = -1;

    bool readAuthoritySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        if (pending_failed_read_slot == static_cast<int>(slot)) {
            pending_failed_read_slot = -1;
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeAuthoritySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        const size_t stored = write_calls == tear_on_write_call
            ? length / 2U : length;
        memcpy(images[slot], input, stored);
        lengths[slot] = stored;
        if (write_calls == fail_readback_on_write_call) {
            pending_failed_read_slot = static_cast<int>(slot);
        }
        return stored == length;
    }

    bool put(uint8_t slot, const MigrationAuthorityRecord &record) {
        size_t length = 0;
        if (slot > 1U || encodeMigrationAuthority(
                record, images[slot], sizeof(images[slot]), length) !=
                MigrationAuthorityStatus::Ok) {
            return false;
        }
        lengths[slot] = length;
        return true;
    }
};

class Role1AuthorityJournalMemoryStore final
    : public MigrationAuthorityCommitJournal {
public:
    uint8_t images[2][kMigrationAuthorityCommitRecordBytes] = {};
    size_t lengths[2] = {};
    size_t write_calls = 0;
    size_t tear_on_write_call = 0;
    size_t fail_readback_on_write_call = 0;
    int pending_failed_read_slot = -1;

    bool readCommitSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        if (pending_failed_read_slot == static_cast<int>(slot)) {
            pending_failed_read_slot = -1;
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeCommitSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        const size_t stored = write_calls == tear_on_write_call
            ? length / 2U : length;
        memcpy(images[slot], input, stored);
        lengths[slot] = stored;
        if (write_calls == fail_readback_on_write_call) {
            pending_failed_read_slot = static_cast<int>(slot);
        }
        return stored == length;
    }

    bool put(uint8_t slot, const MigrationAuthorityCommitRecord &record) {
        if (slot > 1U) return false;
        return encodeMigrationAuthorityCommit(
                   record, images[slot], sizeof(images[slot]),
                   lengths[slot]) == MigrationAuthorityStatus::Ok;
    }
};

class Role1OtaJournalMemoryStore final : public OtaJournalBlobStore {
public:
    uint8_t images[2][kOtaJournalEncodedBytes] = {};
    size_t lengths[2] = {};
    bool present[2] = {};
    size_t write_calls = 0;
    size_t ambiguous_write_call = 0;
    bool perform_write = true;

    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || output == nullptr) {
            return OtaJournalStorageStatus::IoFailure;
        }
        if (!present[index]) return OtaJournalStorageStatus::NotFound;
        if (lengths[index] > capacity) {
            return OtaJournalStorageStatus::ResourceLimit;
        }
        memcpy(output, images[index], lengths[index]);
        length = lengths[index];
        return OtaJournalStorageStatus::Ok;
    }

    OtaJournalStorageStatus writeJournalSlot(
        OtaJournalStorageSlot slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || input == nullptr ||
            length != kOtaJournalEncodedBytes) {
            return OtaJournalStorageStatus::IoFailure;
        }
        if (perform_write) {
            memcpy(images[index], input, length);
            lengths[index] = length;
            present[index] = true;
        }
        return write_calls == ambiguous_write_call
            ? OtaJournalStorageStatus::IoFailure
            : OtaJournalStorageStatus::Ok;
    }

    bool put(OtaJournalStorageSlot slot, const OtaJournalRecord &record) {
        const size_t index = static_cast<size_t>(slot);
        size_t length = 0;
        if (index > 1U || encodeOtaJournal(
                record, images[index], sizeof(images[index]), length) !=
                OtaJournalStatus::Ok) {
            return false;
        }
        lengths[index] = length;
        present[index] = true;
        return true;
    }
};

class FakeBootRetryIssuer final
    : public Role1RescueValidationBootRetryIssuer {
public:
    const void *expected_guard = nullptr;
    uint64_t expected_authorization_serial = 0;
    uint64_t expected_boot_nonce = 0;
    uint64_t expected_observation_serial = 0;
    uint64_t expected_generation = 0;
    uint8_t expected_transaction_digest[32] = {};
    size_t calls = 0;
    bool allow = true;

private:
    bool consumeRescueValidationBootRetryAuthorization(
        const void *guard_identity,
        uint64_t authorization_serial,
        uint64_t boot_session_nonce,
        uint64_t journal_observation_serial,
        uint64_t journal_generation,
        const uint8_t transaction_digest[32]
    ) override {
        ++calls;
        return allow && guard_identity == expected_guard &&
            authorization_serial == expected_authorization_serial &&
            boot_session_nonce == expected_boot_nonce &&
            journal_observation_serial == expected_observation_serial &&
            journal_generation == expected_generation &&
            transaction_digest != nullptr &&
            CryptoProvider::constantTimeEqual(
                transaction_digest, expected_transaction_digest, 32);
    }
};

bool makePhase12AuthorizationRecord(
    OtaJournalRecord &ota,
    uint8_t signed_manifest_digest[32]
) {
    CheckpointFixture fixture;
    if (!makeCheckpointFixture(fixture, 0xA1)) return false;
    memset(&ota, 0, sizeof(ota));
    ota.schema_version = kOtaJournalSchemaVersion;
    ota.generation = fixture.receipt.journal_generation + 1U;
    ota.phase = OtaJournalPhase::RescueValidationTargetWriteIntent;
    OtaJournalTransaction &tx = ota.transaction;
    tx.kind = OtaTransactionKind::RescueValidation;
    fill(tx.transaction_digest, sizeof(tx.transaction_digest), 0x31);
    memcpy(tx.board_id, fixture.authority.board_id, 16);
    tx.source_partition = fixture.receipt.target.partition;
    tx.target_partition = fixture.receipt.source.partition;
    tx.source_image_size = fixture.receipt.target.image_size;
    tx.target_image_size = 512;
    tx.source_software_version = fixture.receipt.target.software_version;
    tx.target_software_version = tx.source_software_version + 1U;
    tx.source_secure_version = fixture.receipt.target.secure_version;
    tx.source_minimum_secure_version =
        fixture.receipt.persistent_minimum_secure_version;
    tx.target_secure_version = tx.source_secure_version;
    memcpy(tx.source_image_digest,
           fixture.receipt.target.image_digest, 32);
    fill(tx.target_image_digest, sizeof(tx.target_image_digest), 0x51);
    tx.source_capability = fixture.receipt.target.capability;
    tx.target_capability = fixture.receipt.target.capability;
    tx.target_capability.role = OtaImageRole::V5RescueMigrator;
    tx.target_capability.readable_schema_mask |=
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    tx.target_capability.verified_image_length = tx.target_image_size;
    tx.persistent_state_generation =
        fixture.receipt.persistent_state_generation;
    tx.persistent_state_installed_software_version =
        fixture.receipt.persistent_installed_software_version;
    memcpy(tx.persistent_state_digest,
           fixture.receipt.persistent_state_digest, 32);
    memcpy(tx.target_persistent_state_digest,
           fixture.receipt.persistent_state_digest, 32);
    fill(signed_manifest_digest, 32, 0x71);
    return validateOtaJournalRecord(ota) == OtaJournalStatus::Ok;
}

bool testCanonicalOtaSnapshotEqualityCoversEverySchema2FieldGroup() {
    OtaJournalRecord snapshot = {};
    uint8_t manifest_digest[32] = {};
    CHECK(makePhase12AuthorizationRecord(snapshot, manifest_digest));
    uint8_t workspace[kRole1OtaJournalSnapshotComparisonBytes];
    memset(workspace, 0xA5, sizeof(workspace));
    CHECK(role1OtaJournalSnapshotsExact(
        snapshot, snapshot, workspace, sizeof(workspace)));
    CHECK(bytesAllZero(workspace, sizeof(workspace)));

    const auto rejected = [&] (const OtaJournalRecord &drift) {
        memset(workspace, 0xA5, sizeof(workspace));
        const bool equal = role1OtaJournalSnapshotsExact(
            snapshot, drift, workspace, sizeof(workspace));
        return !equal && bytesAllZero(workspace, sizeof(workspace));
    };
    OtaJournalRecord drift = snapshot;
    drift.transaction.flags = 1;
    CHECK(rejected(drift));
    drift = snapshot;
    ++drift.transaction.source_image_size;
    CHECK(rejected(drift));
    drift = snapshot;
    ++drift.transaction.target_image_size;
    CHECK(rejected(drift));
    drift = snapshot;
    ++drift.transaction.source_software_version;
    CHECK(rejected(drift));
    drift = snapshot;
    ++drift.transaction.target_software_version;
    CHECK(rejected(drift));
    drift = snapshot;
    ++drift.transaction.source_secure_version;
    CHECK(rejected(drift));
    drift = snapshot;
    ++drift.transaction.source_minimum_secure_version;
    CHECK(rejected(drift));
    drift = snapshot;
    ++drift.transaction.target_secure_version;
    CHECK(rejected(drift));
    drift = snapshot;
    drift.transaction.source_image_digest[0] ^= 0x80U;
    CHECK(rejected(drift));
    drift = snapshot;
    drift.transaction.target_image_digest[0] ^= 0x80U;
    CHECK(rejected(drift));
    drift = snapshot;
    drift.transaction.source_capability.feature_mask ^= 1U;
    CHECK(rejected(drift));
    drift = snapshot;
    drift.transaction.target_capability.feature_mask ^= 1U;
    CHECK(rejected(drift));
    drift = snapshot;
    ++drift.transaction.persistent_state_installed_software_version;
    CHECK(rejected(drift));
    drift = snapshot;
    drift.transaction.target_persistent_state_digest[0] ^= 0x80U;
    CHECK(rejected(drift));
    drift = snapshot;
    drift.transaction.predecessor_receipt.journal_generation = 1;
    drift.transaction.predecessor_receipt.phase = OtaJournalPhase::Confirmed;
    drift.transaction.predecessor_receipt.transaction_kind =
        OtaTransactionKind::CompatibilityUpdate;
    fill(drift.transaction.predecessor_receipt.transaction_digest, 32, 0xB1);
    CHECK(rejected(drift));
    return true;
}

void configureBootRetryIssuer(
    FakeBootRetryIssuer &issuer,
    const void *guard_identity,
    uint64_t authorization_serial,
    uint64_t observation_serial,
    uint64_t boot_nonce,
    const OtaJournalRecord &ota
) {
    issuer.expected_guard = guard_identity;
    issuer.expected_authorization_serial = authorization_serial;
    issuer.expected_observation_serial = observation_serial;
    issuer.expected_boot_nonce = boot_nonce;
    issuer.expected_generation = ota.generation;
    memcpy(issuer.expected_transaction_digest,
           ota.transaction.transaction_digest, 32);
}

bool testBootRetryAuthorizationIsExactOneShotAndInstanceBound() {
    OtaJournalRecord ota = {};
    uint8_t manifest_digest[32] = {};
    CHECK(makePhase12AuthorizationRecord(ota, manifest_digest));
    constexpr uint64_t kAuthorizationSerial = 9;
    constexpr uint64_t kObservationSerial = 13;
    constexpr uint64_t kBootNonce = 17;
    const uint8_t guard_identity = 0xA5;

    FakeRole1Platform platform_a;
    FakeRole1Platform platform_b;
    ProductionRole1MigrationPlanOwner owner_a(platform_a);
    ProductionRole1MigrationPlanOwner owner_b(platform_b);
    AtomicOtaJournalStore journal_a;
    AtomicOtaJournalStore journal_b;
    Role1OtaJournalMemoryStore store_a;
    Role1OtaJournalMemoryStore store_b;

    Role1RescueValidationBootRetryAuthorization forged;
    FakeBootRetryIssuer forged_issuer;
    CHECK(!forged.valid());
    CHECK(!Role1RescueValidationBootRetryAuthorizationTestAccess::attach(
        owner_a, forged));
    CHECK(!Role1RescueValidationBootRetryAuthorizationTestAccess::consume(
        forged, owner_a, journal_a, store_a, kObservationSerial + 1U,
        ota, ota.transaction.transaction_digest, manifest_digest));
    CHECK_EQ(forged_issuer.calls, 0U);

    Role1RescueValidationBootRetryAuthorization exact;
    FakeBootRetryIssuer exact_issuer;
    configureBootRetryIssuer(
        exact_issuer, &guard_identity, kAuthorizationSerial,
        kObservationSerial, kBootNonce, ota);
    Role1RescueValidationBootRetryAuthorizationTestAccess::seed(
        exact, exact_issuer, &guard_identity, owner_a, journal_a, store_a,
        kAuthorizationSerial, kObservationSerial, kBootNonce, ota,
        manifest_digest);
    CHECK(!Role1RescueValidationBootRetryAuthorizationTestAccess::attach(
        owner_b, exact));
    CHECK(exact.valid());
    CHECK(Role1RescueValidationBootRetryAuthorizationTestAccess::attach(
        owner_a, exact));
    CHECK(Role1RescueValidationBootRetryAuthorizationTestAccess::consume(
        exact, owner_a, journal_a, store_a, kObservationSerial + 1U,
        ota, ota.transaction.transaction_digest, manifest_digest));
    CHECK_EQ(exact_issuer.calls, 1U);
    CHECK(!exact.valid());
    CHECK(!Role1RescueValidationBootRetryAuthorizationTestAccess::consume(
        exact, owner_a, journal_a, store_a, kObservationSerial + 2U,
        ota, ota.transaction.transaction_digest, manifest_digest));
    CHECK_EQ(exact_issuer.calls, 1U);

    const auto expect_burned = [&] (
        ProductionRole1MigrationPlanOwner &consumer_owner,
        AtomicOtaJournalStore &journal,
        OtaJournalBlobStore &store,
        uint64_t current_observation_serial,
        const OtaJournalRecord &current_ota,
        const uint8_t *expected_transaction,
        const uint8_t *expected_manifest,
        bool issuer_allows
    ) {
        Role1RescueValidationBootRetryAuthorization authorization;
        FakeBootRetryIssuer issuer;
        issuer.allow = issuer_allows;
        configureBootRetryIssuer(
            issuer, &guard_identity, kAuthorizationSerial,
            kObservationSerial, kBootNonce, ota);
        Role1RescueValidationBootRetryAuthorizationTestAccess::seed(
            authorization, issuer, &guard_identity, owner_a, journal_a,
            store_a, kAuthorizationSerial, kObservationSerial, kBootNonce,
            ota, manifest_digest);
        const bool accepted =
            Role1RescueValidationBootRetryAuthorizationTestAccess::consume(
                authorization, consumer_owner, journal, store,
                current_observation_serial, current_ota,
                expected_transaction, expected_manifest);
        CHECK(!accepted);
        CHECK_EQ(issuer.calls, 1U);
        CHECK(!authorization.valid());
        CHECK(!Role1RescueValidationBootRetryAuthorizationTestAccess::consume(
            authorization, owner_a, journal_a, store_a,
            kObservationSerial + 1U, ota,
            ota.transaction.transaction_digest, manifest_digest));
        CHECK_EQ(issuer.calls, 1U);
        return true;
    };

    CHECK(expect_burned(
        owner_b, journal_a, store_a, kObservationSerial + 1U,
        ota, ota.transaction.transaction_digest, manifest_digest, true));
    CHECK(expect_burned(
        owner_a, journal_b, store_a, kObservationSerial + 1U,
        ota, ota.transaction.transaction_digest, manifest_digest, true));
    CHECK(expect_burned(
        owner_a, journal_a, store_b, kObservationSerial + 1U,
        ota, ota.transaction.transaction_digest, manifest_digest, true));
    CHECK(expect_burned(
        owner_a, journal_a, store_a, kObservationSerial,
        ota, ota.transaction.transaction_digest, manifest_digest, true));
    uint8_t wrong_manifest[32] = {};
    memcpy(wrong_manifest, manifest_digest, sizeof(wrong_manifest));
    wrong_manifest[0] ^= 0x80U;
    CHECK(expect_burned(
        owner_a, journal_a, store_a, kObservationSerial + 1U,
        ota, ota.transaction.transaction_digest, wrong_manifest, true));
    uint8_t wrong_transaction[32] = {};
    memcpy(wrong_transaction, ota.transaction.transaction_digest,
           sizeof(wrong_transaction));
    wrong_transaction[0] ^= 0x80U;
    CHECK(expect_burned(
        owner_a, journal_a, store_a, kObservationSerial + 1U,
        ota, wrong_transaction, manifest_digest, true));
    OtaJournalRecord wrong_board = ota;
    wrong_board.transaction.board_id[0] ^= 0x80U;
    CHECK(expect_burned(
        owner_a, journal_a, store_a, kObservationSerial + 1U,
        wrong_board, ota.transaction.transaction_digest,
        manifest_digest, true));
    CHECK(expect_burned(
        owner_a, journal_a, store_a, kObservationSerial + 1U,
        ota, ota.transaction.transaction_digest, manifest_digest, false));
    return true;
}

class Role1CapsuleMemoryStore final : public V5CapsuleBlobStore {
public:
    uint8_t images[2][kV5CapsuleMaximumBytes] = {};
    size_t lengths[2] = {};

    bool readCapsuleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeCapsuleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }
};

class Role1IntentMemoryStore final
    : public MigrationOperationalIntentBlobStore {
public:
    uint8_t images[2][kMigrationOperationalIntentEncodedBytes] = {};
    size_t lengths[2] = {};
    size_t write_calls = 0;

    bool readOperationalIntentSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeOperationalIntentSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr ||
            length != kMigrationOperationalIntentEncodedBytes) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }
};

class Role1LifecycleMemoryStore final : public MigrationLifecycleBlobStore {
public:
    uint8_t images[2][kMigrationLifecycleRecordBytes] = {};
    size_t lengths[2] = {};
    bool present[2] = {};
    int fail_write_slot = -1;
    size_t write_calls = 0;

    bool readLifecycleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr) return false;
        if (!present[slot]) return true;
        if (lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeLifecycleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr ||
            length != kMigrationLifecycleRecordBytes ||
            static_cast<int>(slot) == fail_write_slot) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        present[slot] = true;
        return true;
    }
};

bool makeAuthorityCommitRecord(
    const MigrationAuthorityRecord &previous,
    uint8_t previous_slot,
    const MigrationAuthorityRecord &next,
    uint8_t target_slot,
    uint64_t journal_generation,
    MigrationAuthorityCommitRecord &record
) {
    record = {};
    record.journal_generation = journal_generation;
    record.state = MigrationAuthorityCommitState::Completed;
    record.target_slot = target_slot;
    record.previous_present = true;
    record.previous_slot = previous_slot;
    record.previous_phase = previous.phase;
    record.next_phase = next.phase;
    record.previous_record_generation = previous.record_generation;
    record.next_record_generation = next.record_generation;
    size_t previous_length = 0;
    size_t next_length = 0;
    uint8_t previous_image[kMigrationAuthorityRecordBytes] = {};
    if (encodeMigrationAuthority(
            previous, previous_image, sizeof(previous_image),
            previous_length) != MigrationAuthorityStatus::Ok ||
        encodeMigrationAuthority(
            next, record.next_authority_image,
            sizeof(record.next_authority_image), next_length) !=
            MigrationAuthorityStatus::Ok ||
        !hashBytes(previous_image, previous_length,
                   record.previous_image_sha256) ||
        !hashBytes(record.next_authority_image, next_length,
                   record.next_image_sha256)) {
        CryptoProvider::secureZero(previous_image, sizeof(previous_image));
        return false;
    }
    CryptoProvider::secureZero(previous_image, sizeof(previous_image));
    return true;
}

class Role1TestEvidenceVerifier final : public MigrationEvidenceVerifier {
public:
    using Hook = void (*)(void *);

    bool accept = true;
    Hook hook = nullptr;
    void *hook_context = nullptr;
    size_t calls = 0;

    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind,
        const MigrationAuthorityRecord &expected
    ) override {
        ++calls;
        if (hook != nullptr &&
            purpose == MigrationEvidencePurpose::CurrentRescueImage) {
            Hook callback = hook;
            hook = nullptr;
            callback(hook_context);
        }
        return accept && expected.record_generation != 0U;
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &,
        OperationalInstallFreshness &freshness
    ) override {
        memset(&freshness, 0, sizeof(freshness));
        return false;
    }

    bool attestRescueOtaPreTlsFreshness(
        const MigrationAuthorityRecord &,
        RescueOtaPreTlsFreshness &freshness
    ) override {
        memset(&freshness, 0, sizeof(freshness));
        return false;
    }
};

struct Role1CutoverHarness {
    Role1AuthorityMemoryStore roots;
    Role1AuthorityJournalMemoryStore journal;
    Role1CapsuleMemoryStore capsule_blobs;
    Role1IntentMemoryStore intent_blobs;
    std::unique_ptr<AtomicMigrationAuthorityStore> authority;
    std::unique_ptr<AtomicV5CapsuleStore> capsule;
    std::unique_ptr<AtomicMigrationOperationalIntentStore> intent;
    std::unique_ptr<TrustedRole1MigrationPlanCoordinator> coordinator;
    Role1TestEvidenceVerifier verifier;
    MigrationAuthorityRecord record = {};
    MigrationAuthorityMetadata metadata = {};
    V5CapsuleMetadata capsule_metadata = {};
    OtaManifestV2 manifest = {};
    OtaV2VerificationContext context = {};
    OtaTransactionContractInput input = {};
    std::vector<uint8_t> legacy_image;
    size_t legacy_length = 0;
    std::vector<uint8_t> workspace;

    Role1CutoverHarness()
        : authority(new AtomicMigrationAuthorityStore()),
          capsule(new AtomicV5CapsuleStore()),
          intent(new AtomicMigrationOperationalIntentStore()),
          coordinator(new TrustedRole1MigrationPlanCoordinator()),
          legacy_image(kPersistentImageMaximumBytes),
          workspace(kV5CapsuleMaximumBytes) {}

    bool initialize() {
        PersistentState state = {};
        initializeEmptyState(state, UINT64_C(0x1122334455667788));
        state.storage_generation = 17;
        state.provisioning.board_identity_provisioned = true;
        fill(state.provisioning.board_id.bytes,
             sizeof(state.provisioning.board_id.bytes), 0x41);
        fill(state.provisioning.board_identity_private_key,
             sizeof(state.provisioning.board_identity_private_key), 0x42);
        state.provisioning.board_identity_public_key[0] = 0x04;
        fill(state.provisioning.board_identity_public_key + 1,
             sizeof(state.provisioning.board_identity_public_key) - 1U,
             0x43);
        if (encodePersistentState(
                state, legacy_image.data(), legacy_image.size(),
                legacy_length) != StateCodecStatus::Ok) {
            clearPersistentState(state);
            return false;
        }
        V5LegacySourceIdentity source = {};
        if (inspectLegacySourceForV5(
                legacy_image.data(), legacy_length, state, source) !=
                V5CapsuleStatus::Ok) {
            clearPersistentState(state);
            return false;
        }
        V5ActivationId activation = {};
        fill(activation.bytes, sizeof(activation.bytes), 0x51);
        if (encodeV5CapsuleFromLegacy(
                legacy_image.data(), legacy_length, state, activation, 1,
                kV5Phase2FeatureMask, capsule_blobs.images[0],
                sizeof(capsule_blobs.images[0]), capsule_blobs.lengths[0],
                capsule_metadata) != V5CapsuleStatus::Ok ||
            capsule->loadLatest(
                capsule_blobs, workspace.data(), workspace.size(), state,
                capsule_metadata) != V5CapsuleStatus::Ok) {
            clearPersistentState(state);
            return false;
        }
        clearPersistentState(state);

        const MigrationRescueIdentity primary =
            migrationImage(0, 0x71, 20);
        const MigrationRescueIdentity rescue =
            migrationImage(1, 0x91, 30);
        MigrationAuthorityRecord shadow = {};
        shadow.record_generation = 2;
        shadow.phase = MigrationPhase::ShadowValidated;
        shadow.required_reader_abi = kMigrationV5ReaderAbi;
        shadow.feature_mask = kV5Phase2FeatureMask;
        shadow.board_epoch = source.board_epoch;
        memcpy(shadow.board_id, capsule_metadata.board_id,
               sizeof(shadow.board_id));
        shadow.activation_id = capsule_metadata.activation_id;
        shadow.capsule = capsuleReference(
            capsule_metadata, capsule->activeSlot());
        shadow.source = source;
        shadow.ota_journal = boundOta(
            11, MigrationBoundOtaPhase::Confirmed, 0xA1);
        shadow.primary_image = primary;
        shadow.primary_ota = shadow.ota_journal;
        shadow.secure_floor.source_image_secure_version =
            primary.secure_version;
        shadow.secure_floor.observed_hardware_secure_floor =
            primary.secure_version;
        MigrationAuthorityRecord rescue_verified = shadow;
        rescue_verified.record_generation = 3;
        rescue_verified.phase = MigrationPhase::RescueVerified;
        rescue_verified.rescue = rescue;
        rescue_verified.ota_journal = boundOta(
            12, MigrationBoundOtaPhase::ParkedRescueConfirmed, 0x91);
        if (validateMigrationTransition(shadow, rescue_verified) !=
                MigrationAuthorityStatus::Ok ||
            !roots.put(0, shadow) || !roots.put(1, rescue_verified)) {
            return false;
        }
        MigrationAuthorityCommitRecord completed = {};
        if (!makeAuthorityCommitRecord(
                shadow, 0, rescue_verified, 1, 2, completed) ||
            !journal.put(0, completed) || !journal.put(1, completed) ||
            authority->load(
                roots, journal, workspace.data(), workspace.size(), record,
                metadata) != MigrationAuthorityStatus::Ok) {
            return false;
        }

        uint8_t private_key[32] = {};
        uint8_t public_key[65] = {};
        if (CryptoProvider::generateP256KeyPair(
                private_key, public_key) != CryptoStatus::Ok) {
            return false;
        }
        memcpy(manifest.product_id.bytes, kRangeLinkOtaProductId,
               sizeof(manifest.product_id.bytes));
        manifest.software_version = 31;
        manifest.secure_version = rescue.secure_version;
        manifest.target_partition = OtaPartition::Ota0;
        manifest.production_profile = true;
        manifest.image_role = OtaImageRole::V5Operational;
        manifest.target_partition_address = kCanonicalOta0Address;
        manifest.target_partition_size = kCanonicalOtaPartitionBytes;
        manifest.image_size = 512;
        manifest.verified_image_length = manifest.image_size;
        fill(manifest.image_digest, sizeof(manifest.image_digest), 0xB1);
        manifest.reader_abi = kRangeLinkOtaReaderAbi;
        manifest.writer_schema = kOtaV5StateSchemaVersion;
        manifest.readable_schema_mask =
            otaReadableSchemaBit(kPersistentSchemaVersionV4) |
            otaReadableSchemaBit(kOtaV5StateSchemaVersion);
        manifest.journal_abi = kRangeLinkOtaJournalAbi;
        manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;
        const bool signed_ok = signManifest(manifest, private_key);
        CryptoProvider::secureZero(private_key, sizeof(private_key));
        if (!signed_ok) return false;

        memcpy(context.base.board_id.bytes, record.board_id,
               sizeof(context.base.board_id.bytes));
        memcpy(context.base.product_id.bytes, kRangeLinkOtaProductId,
               sizeof(context.base.product_id.bytes));
        memcpy(context.base.ota_public_key, public_key,
               sizeof(public_key));
        CryptoProvider::secureZero(public_key, sizeof(public_key));
        context.base.installed_software_version = rescue.software_version;
        context.base.minimum_secure_version = rescue.secure_version;
        context.base.inactive_partition = OtaPartition::Ota0;
        context.base.ota_key_provisioned = true;
        context.inactive_partition_address = kCanonicalOta0Address;
        context.inactive_partition_size = kCanonicalOtaPartitionBytes;
        context.allowed_image_role_mask =
            otaImageRoleMask(OtaImageRole::V5Operational);
        context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
        context.required_journal_abi = kRangeLinkOtaJournalAbi;
        context.required_authority_abi = kRangeLinkMigrationAuthorityAbi;

        input.kind = OtaTransactionKind::RescueToOperational;
        memcpy(input.board_id, record.board_id, sizeof(input.board_id));
        if (makeVerifiedOtaManifestV2Evidence(
                manifest, context, input.verified_manifest) != OtaStatus::Ok) {
            return false;
        }
        input.source = contractForMigrationImage(
            rescue, OtaImageRole::V5RescueMigrator);
        if (makeOtaImageContract(manifest, input.target) !=
                OtaTransactionContractStatus::Ok) {
            return false;
        }
        input.source_minimum_secure_version = rescue.secure_version;
        input.persistent_state_generation = source.storage_generation;
        input.persistent_state_installed_software_version =
            primary.software_version;
        memcpy(input.persistent_state_digest, source.image_sha256,
               sizeof(input.persistent_state_digest));
        memcpy(input.target_persistent_state_digest, source.image_sha256,
               sizeof(input.target_persistent_state_digest));
        input.predecessor_receipt.journal_generation = 13;
        input.predecessor_receipt.phase = OtaJournalPhase::RescueMaintenance;
        input.predecessor_receipt.transaction_kind =
            OtaTransactionKind::EnterParkedRescueForMaintenance;
        fill(input.predecessor_receipt.transaction_digest,
             sizeof(input.predecessor_receipt.transaction_digest), 0xC1);
        return true;
    }

    bool issueRuntime(MigrationRuntimeEvidence &runtime) {
        V5LoadedCapsuleEvidence capsule_evidence;
        return capsule->issueLoadedEvidence(
                   capsule_blobs, workspace.data(), workspace.size(),
                   capsule_evidence) == V5CapsuleStatus::Ok &&
            authority->verifyRuntimeEvidence(
                verifier, capsule_evidence, workspace.data(),
                workspace.size(), runtime) == MigrationAuthorityStatus::Ok;
    }

    bool issueCapsule(V5LoadedCapsuleEvidence &evidence) {
        return capsule->issueLoadedEvidence(
                   capsule_blobs, workspace.data(), workspace.size(),
                   evidence) == V5CapsuleStatus::Ok;
    }

    TrustedRole1MigrationPlanStatus firstArm(
        MigrationRuntimeEvidence *extra_stale_runtime = nullptr
    ) {
        MigrationRuntimeEvidence runtime;
        V5LoadedCapsuleEvidence capsule_evidence;
        if (!issueRuntime(runtime) ||
            (extra_stale_runtime != nullptr &&
             !issueRuntime(*extra_stale_runtime)) ||
            !issueCapsule(capsule_evidence)) {
            return TrustedRole1MigrationPlanStatus::EvidenceFailure;
        }
        return coordinator->stageAndArmCutover(
            *authority, roots, journal, record, metadata, *intent,
            intent_blobs, manifest, context, input, runtime,
            capsule_evidence, legacy_image.data(), legacy_length,
            workspace.data(), workspace.size());
    }

    bool reboot() {
        authority.reset(new AtomicMigrationAuthorityStore());
        intent.reset(new AtomicMigrationOperationalIntentStore());
        coordinator.reset(new TrustedRole1MigrationPlanCoordinator());
        capsule.reset(new AtomicV5CapsuleStore());
        PersistentState scratch = {};
        V5CapsuleMetadata loaded_capsule = {};
        const bool capsule_ok = capsule->loadLatest(
            capsule_blobs, workspace.data(), workspace.size(), scratch,
            loaded_capsule) == V5CapsuleStatus::Ok;
        clearPersistentState(scratch);
        return capsule_ok && authority->load(
            roots, journal, workspace.data(), workspace.size(), record,
            metadata) == MigrationAuthorityStatus::Ok;
    }

    TrustedRole1MigrationPlanStatus replicateFresh() {
        MigrationRuntimeEvidence runtime;
        V5LoadedCapsuleEvidence capsule_evidence;
        if (!issueRuntime(runtime) || !issueCapsule(capsule_evidence)) {
            return TrustedRole1MigrationPlanStatus::EvidenceFailure;
        }
        return coordinator->replicateCutoverArmedPeer(
            *authority, roots, journal, record, metadata, *intent,
            intent_blobs, runtime, capsule_evidence, legacy_image.data(),
            legacy_length, workspace.data(), workspace.size());
    }
};

OtaBootObservation parkedTerminalObservation(
    const OtaJournalRecord &record
) {
    OtaBootObservation observation = {};
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.current_boot_session_nonce = UINT64_C(0xB007A001);
    (void)canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota0, observation.canonical_ota0);
    (void)canonicalOtaPartitionIdentity(
        OtaImageSlot::Ota1, observation.canonical_ota1);
    observation.running_partition = record.transaction.source_partition;
    observation.boot_partition = record.transaction.source_partition;
    observation.running_state = OtaPlatformImageState::Valid;

    observation.source.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.source.partition = record.transaction.source_partition;
    observation.source.image_size = record.transaction.source_image_size;
    memcpy(observation.source.image_digest,
           record.transaction.source_image_digest,
           sizeof(observation.source.image_digest));
    observation.source.software_version =
        record.transaction.source_software_version;
    observation.source.secure_version =
        record.transaction.source_secure_version;
    observation.source.state = OtaPlatformImageState::Valid;
    observation.source.capability = record.transaction.source_capability;
    observation.running_image = observation.source;

    observation.target.evidence_status = OtaImageEvidenceStatus::Verified;
    observation.target.partition = record.transaction.target_partition;
    observation.target.image_size = record.transaction.target_image_size;
    memcpy(observation.target.image_digest,
           record.transaction.target_image_digest,
           sizeof(observation.target.image_digest));
    observation.target.software_version =
        record.transaction.target_software_version;
    observation.target.secure_version =
        record.transaction.target_secure_version;
    observation.target.state = OtaPlatformImageState::Valid;
    observation.target.capability = record.transaction.target_capability;

    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.board_identity_provisioned = true;
    memcpy(observation.protected_state.board_id,
           record.transaction.board_id,
           sizeof(observation.protected_state.board_id));
    observation.protected_state.active_generation =
        record.transaction.persistent_state_generation;
    memcpy(observation.protected_state.active_digest,
           record.transaction.persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        record.transaction.persistent_state_installed_software_version;
    observation.protected_state.minimum_secure_version =
        record.transaction.source_minimum_secure_version;
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    observation.hardware_secure_floor =
        record.transaction.source_secure_version;
    observation.local_health = OtaLocalHealth::Passed;
    return observation;
}

struct Role1TerminalAcceptanceHarness {
    Role1CutoverHarness base;
    Role1OtaJournalMemoryStore ota_blobs;
    std::unique_ptr<AtomicOtaJournalStore> ota;
    std::unique_ptr<ProductionRole1MigrationPlanOwner> owner;
    FakeRole1Platform platform;
    OtaJournalRecord ota_record = {};
    OtaBootObservation observation = {};
    uint64_t observation_sequence = 0;

    Role1TerminalAcceptanceHarness()
        : ota(new AtomicOtaJournalStore()),
          owner(new ProductionRole1MigrationPlanOwner(platform)) {}

    bool initialize() {
        if (!base.initialize()) return false;

        // Return the real authority to the exact ShadowValidated predecessor
        // so the test exercises the production successor commit rather than
        // the already-bound idempotent branch.
        MigrationAuthorityRecord shadow = base.record;
        shadow.record_generation = 2;
        shadow.phase = MigrationPhase::ShadowValidated;
        CryptoProvider::secureZero(&shadow.rescue, sizeof(shadow.rescue));
        shadow.ota_journal = shadow.primary_ota;
        MigrationAuthorityRecord legacy = shadow;
        legacy.record_generation = 1;
        legacy.phase = MigrationPhase::Legacy;
        legacy.required_reader_abi = 0;
        CryptoProvider::secureZero(
            &legacy.activation_id, sizeof(legacy.activation_id));
        CryptoProvider::secureZero(&legacy.capsule, sizeof(legacy.capsule));
        legacy.capsule.slot = kMigrationNoCapsuleSlot;
        base.roots = Role1AuthorityMemoryStore{};
        base.journal = Role1AuthorityJournalMemoryStore{};
        base.authority.reset(new AtomicMigrationAuthorityStore());
        MigrationAuthorityCommitRecord shadow_commit = {};
        if (validateMigrationTransition(legacy, shadow) !=
                MigrationAuthorityStatus::Ok ||
            !makeAuthorityCommitRecord(
                legacy, 0, shadow, 1, 1, shadow_commit) ||
            !base.roots.put(0, legacy) || !base.roots.put(1, shadow) ||
            !base.journal.put(0, shadow_commit) ||
            !base.journal.put(1, shadow_commit)) {
            fprintf(stderr, "terminal harness: seed authority failed\n");
            return false;
        }
        const MigrationAuthorityStatus authority_loaded =
            base.authority->load(
                base.roots, base.journal, base.workspace.data(),
                base.workspace.size(), base.record, base.metadata);
        if (authority_loaded != MigrationAuthorityStatus::Ok ||
            base.record.phase != MigrationPhase::ShadowValidated) {
            fprintf(stderr, "terminal harness: authority load=%u phase=%u\n",
                    static_cast<unsigned>(authority_loaded),
                    static_cast<unsigned>(base.record.phase));
            return false;
        }

        const MigrationRescueIdentity rescue = migrationImage(1, 0x91, 30);
        const OtaImageContract source = contractForMigrationImage(
            shadow.primary_image, OtaImageRole::CompatibilityOperational);
        const OtaImageContract target = contractForMigrationImage(
            rescue, OtaImageRole::V5RescueMigrator);
        initializeOtaJournalNone(ota_record);
        ota_record.schema_version = kOtaJournalSchemaVersion;
        ota_record.generation = 12;
        ota_record.phase = OtaJournalPhase::RescueParked;
        OtaJournalTransaction &tx = ota_record.transaction;
        tx.kind = OtaTransactionKind::RescueValidation;
        fill(tx.transaction_digest, sizeof(tx.transaction_digest), 0x91);
        memcpy(tx.board_id, shadow.board_id, sizeof(tx.board_id));
        tx.source_partition = source.partition;
        tx.target_partition = target.partition;
        tx.source_image_size = source.image_size;
        tx.target_image_size = target.image_size;
        tx.source_software_version = source.software_version;
        tx.target_software_version = target.software_version;
        tx.source_secure_version = source.secure_version;
        tx.source_minimum_secure_version =
            shadow.secure_floor.source_image_secure_version;
        tx.target_secure_version = target.secure_version;
        memcpy(tx.source_image_digest, source.image_digest,
               sizeof(tx.source_image_digest));
        memcpy(tx.target_image_digest, target.image_digest,
               sizeof(tx.target_image_digest));
        tx.source_capability = compatibilityCapability(source.image_size);
        memcpy(tx.target_capability.product_id, target.product_id,
               sizeof(tx.target_capability.product_id));
        tx.target_capability.role = target.role;
        tx.target_capability.reader_abi = target.reader_abi;
        tx.target_capability.writer_schema = target.writer_schema;
        tx.target_capability.readable_schema_mask =
            target.readable_schema_mask;
        tx.target_capability.journal_abi = target.journal_abi;
        tx.target_capability.authority_abi = target.authority_abi;
        tx.target_capability.feature_mask = target.feature_mask;
        tx.target_capability.verified_image_length =
            target.verified_image_length;
        tx.persistent_state_generation = shadow.source.storage_generation;
        tx.persistent_state_installed_software_version =
            shadow.primary_image.software_version;
        memcpy(tx.persistent_state_digest, shadow.source.image_sha256,
               sizeof(tx.persistent_state_digest));
        memcpy(tx.target_persistent_state_digest, shadow.source.image_sha256,
               sizeof(tx.target_persistent_state_digest));
        const OtaJournalStatus record_status =
            validateOtaJournalRecord(ota_record);
        if (record_status != OtaJournalStatus::Ok) {
            fprintf(stderr, "terminal harness: record validate=%u\n",
                    static_cast<unsigned>(record_status));
            return false;
        }
        if (!ota_blobs.put(OtaJournalStorageSlot::A, ota_record) ||
            !ota_blobs.put(OtaJournalStorageSlot::B, ota_record)) {
            fprintf(stderr, "terminal harness: seed OTA failed\n");
            return false;
        }
        const OtaJournalStatus journal_loaded =
            ota->load(ota_blobs, ota_record);
        if (journal_loaded != OtaJournalStatus::Ok) {
            fprintf(stderr, "terminal harness: journal load=%u\n",
                    static_cast<unsigned>(journal_loaded));
            return false;
        }
        observation = parkedTerminalObservation(ota_record);
        return true;
    }

    bool freshEvidence(
        OtaTerminalReceipt &receipt,
        VerifiedOtaTerminalReceipt &proof,
        V5LoadedCapsuleEvidence &capsule
    ) {
        return makeOtaTerminalReceipt(ota_record, observation, receipt) &&
            ota->makeVerifiedTerminalReceipt(
                ota_blobs, ota_record, observation,
                ++observation_sequence, proof) == OtaJournalStatus::Ok &&
            base.capsule->issueLoadedEvidence(
                base.capsule_blobs, base.workspace.data(),
                base.workspace.size(), capsule) == V5CapsuleStatus::Ok;
    }

    TrustedRole1MigrationPlanStatus accept(
        const OtaTerminalReceipt *receipt,
        VerifiedOtaTerminalReceipt *proof,
        V5LoadedCapsuleEvidence *capsule
    ) {
        return owner->acceptRescueValidationTerminal(
            *base.authority, base.roots, base.journal, base.record,
            base.metadata, *ota, ota_blobs, ota_record, receipt, proof,
            capsule, base.workspace.data(), base.workspace.size());
    }
};

bool testParkedTerminalAcceptanceAndExactNoneIdempotence() {
    Role1TerminalAcceptanceHarness harness;
    CHECK(harness.initialize());
    OtaTerminalReceipt receipt = {};
    VerifiedOtaTerminalReceipt proof;
    V5LoadedCapsuleEvidence capsule;
    CHECK(harness.freshEvidence(receipt, proof, capsule));
    CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
             TrustedRole1MigrationPlanStatus::Ok);
    CHECK_EQ(harness.base.record.phase, MigrationPhase::RescueVerified);
    CHECK_EQ(harness.ota_record.phase, OtaJournalPhase::None);
    CHECK_EQ(harness.ota_record.generation, 13U);
    const size_t root_writes = harness.base.roots.write_calls;
    const size_t authority_journal_writes = harness.base.journal.write_calls;
    const size_t ota_writes = harness.ota_blobs.write_calls;
    CHECK_EQ(harness.accept(nullptr, nullptr, nullptr),
             TrustedRole1MigrationPlanStatus::AlreadyComplete);
    CHECK_EQ(harness.base.roots.write_calls, root_writes);
    CHECK_EQ(harness.base.journal.write_calls, authority_journal_writes);
    CHECK_EQ(harness.ota_blobs.write_calls, ota_writes);
    return true;
}

bool testParkedTerminalAuthorityCutRequiresFreshProofThenRecovers() {
    Role1TerminalAcceptanceHarness harness;
    CHECK(harness.initialize());
    OtaTerminalReceipt receipt = {};
    VerifiedOtaTerminalReceipt proof;
    V5LoadedCapsuleEvidence capsule;
    CHECK(harness.freshEvidence(receipt, proof, capsule));
    harness.base.roots.tear_on_write_call =
        harness.base.roots.write_calls + 1U;
    const TrustedRole1MigrationPlanStatus cut =
        harness.accept(&receipt, &proof, &capsule);
    CHECK(cut == TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof ||
          cut == TrustedRole1MigrationPlanStatus::AuthorityFailure ||
          cut == TrustedRole1MigrationPlanStatus::RecoveryRequired);
    harness.base.roots.tear_on_write_call = 0;
    CHECK_EQ(harness.base.authority->load(
                 harness.base.roots, harness.base.journal,
                 harness.base.workspace.data(), harness.base.workspace.size(),
                 harness.base.record, harness.base.metadata),
             MigrationAuthorityStatus::Ok);
    if (harness.base.record.phase == MigrationPhase::ShadowValidated) {
        CHECK(harness.freshEvidence(receipt, proof, capsule));
        CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
                 TrustedRole1MigrationPlanStatus::Ok);
    } else {
        CHECK_EQ(harness.base.record.phase, MigrationPhase::RescueVerified);
        CHECK_EQ(harness.ota->load(harness.ota_blobs, harness.ota_record),
                 OtaJournalStatus::Ok);
        CHECK(harness.freshEvidence(receipt, proof, capsule));
        CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
                 TrustedRole1MigrationPlanStatus::Ok);
    }
    CHECK_EQ(harness.ota_record.phase, OtaJournalPhase::None);
    CHECK_EQ(harness.ota_record.generation, 13U);
    return true;
}

bool testParkedTerminalRvParkedRetryAndAmbiguousStore() {
    {
        Role1TerminalAcceptanceHarness harness;
        CHECK(harness.initialize());
        OtaTerminalReceipt receipt = {};
        VerifiedOtaTerminalReceipt proof;
        V5LoadedCapsuleEvidence capsule;
        CHECK(harness.freshEvidence(receipt, proof, capsule));
        harness.ota_blobs.perform_write = false;
        harness.ota_blobs.ambiguous_write_call =
            harness.ota_blobs.write_calls + 1U;
        CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
                 TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof);
        CHECK_EQ(harness.base.record.phase, MigrationPhase::RescueVerified);
        CHECK_EQ(harness.ota_record.phase, OtaJournalPhase::RescueParked);
        harness.ota_blobs.perform_write = true;
        harness.ota_blobs.ambiguous_write_call = 0;
        CHECK(harness.freshEvidence(receipt, proof, capsule));
        CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
                 TrustedRole1MigrationPlanStatus::Ok);
        CHECK_EQ(harness.ota_record.phase, OtaJournalPhase::None);
    }
    {
        Role1TerminalAcceptanceHarness harness;
        CHECK(harness.initialize());
        OtaTerminalReceipt receipt = {};
        VerifiedOtaTerminalReceipt proof;
        V5LoadedCapsuleEvidence capsule;
        CHECK(harness.freshEvidence(receipt, proof, capsule));
        harness.ota_blobs.ambiguous_write_call =
            harness.ota_blobs.write_calls + 1U;
        CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
                 TrustedRole1MigrationPlanStatus::Ok);
        CHECK_EQ(harness.ota_record.phase, OtaJournalPhase::None);
        CHECK_EQ(harness.ota_record.generation, 13U);
    }
    return true;
}

bool testParkedTerminalTamperAndWrongNoneGenerationFailClosed() {
    {
        Role1TerminalAcceptanceHarness harness;
        CHECK(harness.initialize());
        OtaTerminalReceipt receipt = {};
        VerifiedOtaTerminalReceipt proof;
        V5LoadedCapsuleEvidence capsule;
        CHECK(harness.freshEvidence(receipt, proof, capsule));
        const size_t root_writes = harness.base.roots.write_calls;
        const size_t authority_journal_writes =
            harness.base.journal.write_calls;
        // A fresh physical reload revokes the old journal observation even
        // though the opaque object's local valid bit remains set.
        CHECK_EQ(harness.ota->load(
                     harness.ota_blobs, harness.ota_record),
                 OtaJournalStatus::Ok);
        CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
                 TrustedRole1MigrationPlanStatus::NeedsFreshTerminalProof);
        CHECK_EQ(harness.base.record.phase,
                 MigrationPhase::ShadowValidated);
        CHECK_EQ(harness.base.roots.write_calls, root_writes);
        CHECK_EQ(harness.base.journal.write_calls,
                 authority_journal_writes);
        CHECK_EQ(harness.ota_record.phase, OtaJournalPhase::RescueParked);
    }
    {
        Role1TerminalAcceptanceHarness harness;
        CHECK(harness.initialize());
        OtaTerminalReceipt receipt = {};
        VerifiedOtaTerminalReceipt proof;
        V5LoadedCapsuleEvidence capsule;
        CHECK(harness.freshEvidence(receipt, proof, capsule));
        // Keep the envelope generation/digest unchanged while changing a
        // non-identity field. The raw value must exact-match the opaque proof
        // before authority may publish RescueVerified.
        receipt.target.image_digest[0] ^= 1U;
        CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
                 TrustedRole1MigrationPlanStatus::InvalidState);
        CHECK_EQ(harness.base.record.phase,
                 MigrationPhase::ShadowValidated);
        CHECK_EQ(harness.ota_record.phase, OtaJournalPhase::RescueParked);
    }
    {
        Role1TerminalAcceptanceHarness harness;
        CHECK(harness.initialize());
        OtaTerminalReceipt receipt = {};
        VerifiedOtaTerminalReceipt proof;
        V5LoadedCapsuleEvidence capsule;
        CHECK(harness.freshEvidence(receipt, proof, capsule));
        CHECK_EQ(harness.accept(&receipt, &proof, &capsule),
                 TrustedRole1MigrationPlanStatus::Ok);
        OtaJournalRecord wrong_none = {};
        initializeOtaJournalNone(wrong_none);
        wrong_none.generation = 14;
        harness.ota_blobs = Role1OtaJournalMemoryStore{};
        CHECK(harness.ota_blobs.put(OtaJournalStorageSlot::A, wrong_none));
        CHECK(harness.ota_blobs.put(OtaJournalStorageSlot::B, wrong_none));
        harness.ota.reset(new AtomicOtaJournalStore());
        harness.ota_record = wrong_none;
        CHECK_EQ(harness.accept(nullptr, nullptr, nullptr),
                 TrustedRole1MigrationPlanStatus::InvalidState);
    }
    return true;
}

bool makeWrongCapsuleEvidence(
    Role1CutoverHarness &harness,
    Role1CapsuleMemoryStore &wrong_blobs,
    AtomicV5CapsuleStore &wrong_store,
    V5LoadedCapsuleEvidence &evidence
) {
    PersistentState scratch = {};
    V5LegacySourceIdentity ignored_source = {};
    if (inspectLegacySourceForV5(
            harness.legacy_image.data(), harness.legacy_length, scratch,
            ignored_source) != V5CapsuleStatus::Ok) {
        clearPersistentState(scratch);
        return false;
    }
    V5ActivationId wrong_activation = {};
    fill(wrong_activation.bytes, sizeof(wrong_activation.bytes), 0xE1);
    V5CapsuleMetadata wrong_metadata = {};
    const bool encoded = encodeV5CapsuleFromLegacy(
        harness.legacy_image.data(), harness.legacy_length, scratch,
        wrong_activation, 1, kV5Phase2FeatureMask, wrong_blobs.images[0],
        sizeof(wrong_blobs.images[0]), wrong_blobs.lengths[0],
        wrong_metadata) == V5CapsuleStatus::Ok;
    const bool loaded = encoded && wrong_store.loadLatest(
        wrong_blobs, harness.workspace.data(), harness.workspace.size(),
        scratch, wrong_metadata) == V5CapsuleStatus::Ok;
    clearPersistentState(scratch);
    return loaded && wrong_store.issueLoadedEvidence(
        wrong_blobs, harness.workspace.data(), harness.workspace.size(),
        evidence) == V5CapsuleStatus::Ok;
}

bool seedPermittedLifecycle(
    const Role1CutoverHarness &harness,
    Role1LifecycleMemoryStore &storage,
    bool tamper_immutable_lineage = false
) {
#if !defined(RANGELINK_FACTORY_PROVISIONING_TOOL)
    (void)harness;
    (void)storage;
    return false;
#else
    MigrationLifecycleRootIdentity root = {};
    MigrationAuthorityRecord &legacy = root.authority;
    legacy.record_generation = 1;
    legacy.phase = MigrationPhase::Legacy;
    legacy.required_reader_abi = 0;
    legacy.feature_mask = kV5Phase2FeatureMask;
    legacy.board_epoch = harness.record.board_epoch;
    memcpy(legacy.board_id, harness.record.board_id,
           sizeof(legacy.board_id));
    legacy.capsule.slot = kMigrationNoCapsuleSlot;
    legacy.source = harness.record.source;
    legacy.primary_image = harness.record.primary_image;
    legacy.secure_floor = harness.record.secure_floor;
    uint8_t authority_image[kMigrationAuthorityRecordBytes] = {};
    size_t authority_length = 0;
    if (encodeMigrationAuthority(
            legacy, authority_image, sizeof(authority_image),
            authority_length) != MigrationAuthorityStatus::Ok ||
        !hashBytes(authority_image, authority_length,
                   root.authority_image_sha256)) {
        CryptoProvider::secureZero(authority_image,
                                   sizeof(authority_image));
        return false;
    }
    CryptoProvider::secureZero(authority_image, sizeof(authority_image));
    uint8_t binding[kV5DigestBytes] = {};
    memcpy(binding, harness.record.ota_journal.transaction_digest,
           sizeof(binding));
    if (tamper_immutable_lineage) binding[0] ^= 1U;
    uint8_t encoded[kMigrationLifecycleRecordBytes] = {};
    size_t encoded_length = 0;
    const bool ok = encodeFactoryProvisionedLegacyPermittedLifecycle(
        root, binding, encoded, sizeof(encoded), encoded_length);
    CryptoProvider::secureZero(binding, sizeof(binding));
    CryptoProvider::secureZero(&root, sizeof(root));
    if (!ok || encoded_length != sizeof(encoded)) {
        CryptoProvider::secureZero(encoded, sizeof(encoded));
        return false;
    }
    for (uint8_t slot = 0; slot < 2; ++slot) {
        memcpy(storage.images[slot], encoded, sizeof(encoded));
        storage.lengths[slot] = sizeof(encoded);
        storage.present[slot] = true;
    }
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    return true;
#endif
}

bool testLifecycleLineageTamperQuarantines() {
    Role1CutoverHarness harness;
    CHECK(harness.initialize());
    CHECK_EQ(harness.firstArm(),
             TrustedRole1MigrationPlanStatus::PeerReplicationRequired);
    CHECK_EQ(harness.replicateFresh(), TrustedRole1MigrationPlanStatus::Ok);
    Role1LifecycleMemoryStore lifecycle_blobs;
    Role1LifecycleMemoryStore tampered_lineage;
    CHECK(seedPermittedLifecycle(harness, lifecycle_blobs));
    CHECK(seedPermittedLifecycle(harness, tampered_lineage, true));
    memcpy(lifecycle_blobs.images[1], tampered_lineage.images[1],
           sizeof(lifecycle_blobs.images[1]));
    lifecycle_blobs.lengths[1] = tampered_lineage.lengths[1];
    lifecycle_blobs.present[1] = true;
    AtomicMigrationLifecycleLatch lifecycle;
    MigrationRuntimeEvidence runtime;
    CHECK(harness.issueRuntime(runtime));
    const size_t writes_before = lifecycle_blobs.write_calls;
    CHECK_EQ(harness.coordinator->forbidLegacyAfterBothAuthorityPeersArmed(
                 *harness.authority, harness.roots, harness.journal,
                 harness.record, lifecycle, lifecycle_blobs, &runtime,
                 harness.workspace.data(), harness.workspace.size()),
             TrustedRole1MigrationPlanStatus::Quarantined);
    CHECK_EQ(lifecycle_blobs.write_calls, writes_before);
    CHECK(lifecycle.quarantined());
    AtomicMigrationLifecycleLatch rebooted;
    CHECK_EQ(rebooted.load(lifecycle_blobs, harness.record.board_id),
             MigrationLifecycleStatus::DivergentSlots);
    CHECK(rebooted.quarantined());
    CHECK_EQ(rebooted.repairRedundancy(lifecycle_blobs),
             MigrationLifecycleStatus::Quarantined);
    CHECK_EQ(lifecycle_blobs.write_calls, writes_before);
    return true;
}

void driftIntentObservation(void *opaque) {
    Role1CutoverHarness *const harness =
        static_cast<Role1CutoverHarness *>(opaque);
    if (harness == nullptr) return;
    MigrationOperationalIntentEvidence evidence;
    (void)harness->intent->loadForAuthority(
        harness->intent_blobs, harness->record.board_id,
        harness->record.board_epoch, harness->record, harness->metadata,
        evidence);
}

bool testTypedFirstArmPeerAndForbidRecovery() {
    Role1CutoverHarness harness;
    CHECK(harness.initialize());
    MigrationRuntimeEvidence stale_runtime;
    CHECK_EQ(harness.firstArm(&stale_runtime),
             TrustedRole1MigrationPlanStatus::PeerReplicationRequired);
    CHECK_EQ(harness.record.phase, MigrationPhase::CutoverArmed);
    CHECK_EQ(harness.record.record_generation, 4U);
    CHECK(!harness.authority->bothSlotsAtLeastArmed());

    Role1LifecycleMemoryStore premature_lifecycle;
    AtomicMigrationLifecycleLatch premature_latch;
    CHECK(seedPermittedLifecycle(harness, premature_lifecycle));
    MigrationRuntimeEvidence premature_runtime;
    CHECK(harness.issueRuntime(premature_runtime));
    CHECK_EQ(harness.coordinator->forbidLegacyAfterBothAuthorityPeersArmed(
                 *harness.authority, harness.roots, harness.journal,
                 harness.record, premature_latch, premature_lifecycle,
                 &premature_runtime, harness.workspace.data(),
                 harness.workspace.size()),
             TrustedRole1MigrationPlanStatus::InvalidState);

    MigrationAuthorityRecord forged_peer = harness.record;
    ++forged_peer.record_generation;
    V5LoadedCapsuleEvidence raw_capsule;
    CHECK(harness.issueCapsule(raw_capsule));
    const size_t raw_root_writes = harness.roots.write_calls;
    const size_t raw_journal_writes = harness.journal.write_calls;
    CHECK_EQ(harness.authority->commit(
                 harness.roots, harness.journal, forged_peer, &raw_capsule,
                 harness.legacy_image.data(), harness.legacy_length, nullptr,
                 harness.workspace.data(), harness.workspace.size(),
                 harness.metadata),
             MigrationAuthorityStatus::IllegalTransition);
    CHECK_EQ(harness.roots.write_calls, raw_root_writes);
    CHECK_EQ(harness.journal.write_calls, raw_journal_writes);
    CHECK_EQ(harness.authority->load(
                 harness.roots, harness.journal, harness.workspace.data(),
                 harness.workspace.size(), harness.record, harness.metadata),
             MigrationAuthorityStatus::Ok);

    V5LoadedCapsuleEvidence capsule_for_stale;
    CHECK(harness.issueCapsule(capsule_for_stale));
    const TrustedRole1MigrationPlanStatus stale_status =
        harness.coordinator->replicateCutoverArmedPeer(
            *harness.authority, harness.roots, harness.journal,
            harness.record, harness.metadata, *harness.intent,
            harness.intent_blobs, stale_runtime, capsule_for_stale,
            harness.legacy_image.data(), harness.legacy_length,
            harness.workspace.data(), harness.workspace.size());
    CHECK(stale_status != TrustedRole1MigrationPlanStatus::Ok);
    CHECK_EQ(harness.roots.write_calls, raw_root_writes);
    CHECK_EQ(harness.journal.write_calls, raw_journal_writes);

    MigrationRuntimeEvidence wrong_capsule_runtime;
    CHECK(harness.issueRuntime(wrong_capsule_runtime));
    Role1CapsuleMemoryStore wrong_blobs;
    AtomicV5CapsuleStore wrong_store;
    V5LoadedCapsuleEvidence wrong_capsule;
    CHECK(makeWrongCapsuleEvidence(
        harness, wrong_blobs, wrong_store, wrong_capsule));
    const TrustedRole1MigrationPlanStatus wrong_status =
        harness.coordinator->replicateCutoverArmedPeer(
            *harness.authority, harness.roots, harness.journal,
            harness.record, harness.metadata, *harness.intent,
            harness.intent_blobs, wrong_capsule_runtime, wrong_capsule,
            harness.legacy_image.data(), harness.legacy_length,
            harness.workspace.data(), harness.workspace.size());
    CHECK(wrong_status != TrustedRole1MigrationPlanStatus::Ok);
    CHECK_EQ(harness.roots.write_calls, raw_root_writes);
    CHECK_EQ(harness.journal.write_calls, raw_journal_writes);

    const TrustedRole1MigrationPlanStatus replicated =
        harness.replicateFresh();
    CHECK_EQ(replicated, TrustedRole1MigrationPlanStatus::Ok);
    CHECK(harness.authority->bothSlotsAtLeastArmed());
    CHECK_EQ(harness.record.record_generation, 5U);

    Role1LifecycleMemoryStore lifecycle_blobs;
    CHECK(seedPermittedLifecycle(harness, lifecycle_blobs));
    AtomicMigrationLifecycleLatch lifecycle;
    MigrationRuntimeEvidence forbid_runtime;
    CHECK(harness.issueRuntime(forbid_runtime));
    lifecycle_blobs.fail_write_slot = 0;
    CHECK_EQ(harness.coordinator->forbidLegacyAfterBothAuthorityPeersArmed(
                 *harness.authority, harness.roots, harness.journal,
                 harness.record, lifecycle, lifecycle_blobs,
                 &forbid_runtime, harness.workspace.data(),
                 harness.workspace.size()),
             TrustedRole1MigrationPlanStatus::LifecycleFailure);
    lifecycle_blobs.fail_write_slot = -1;
    AtomicMigrationLifecycleLatch rebooted_lifecycle;
    const TrustedRole1MigrationPlanStatus repair_status =
        harness.coordinator->forbidLegacyAfterBothAuthorityPeersArmed(
            *harness.authority, harness.roots, harness.journal,
            harness.record, rebooted_lifecycle, lifecycle_blobs, nullptr,
            harness.workspace.data(), harness.workspace.size());
    CHECK_EQ(repair_status, TrustedRole1MigrationPlanStatus::AlreadyComplete);
    AtomicMigrationLifecycleLatch exact_lifecycle;
    CHECK_EQ(exact_lifecycle.load(lifecycle_blobs, harness.record.board_id),
             MigrationLifecycleStatus::Ok);
    CHECK(exact_lifecycle.legacyPermanentlyForbidden());
    return true;
}

bool testPeerIntentTamperAndSerialDrift() {
    for (uint8_t slot = 0; slot < 2; ++slot) {
        Role1CutoverHarness harness;
        CHECK(harness.initialize());
        CHECK_EQ(harness.firstArm(),
                 TrustedRole1MigrationPlanStatus::PeerReplicationRequired);
        CHECK_EQ(harness.intent_blobs.lengths[slot],
                 kMigrationOperationalIntentEncodedBytes);
        harness.intent_blobs.images[slot][20] ^= 1U;
        MigrationRuntimeEvidence runtime;
        V5LoadedCapsuleEvidence capsule;
        CHECK(harness.issueRuntime(runtime));
        CHECK(harness.issueCapsule(capsule));
        const size_t root_writes = harness.roots.write_calls;
        const size_t journal_writes = harness.journal.write_calls;
        const TrustedRole1MigrationPlanStatus status =
            harness.coordinator->replicateCutoverArmedPeer(
                *harness.authority, harness.roots, harness.journal,
                harness.record, harness.metadata, *harness.intent,
                harness.intent_blobs, runtime, capsule,
                harness.legacy_image.data(), harness.legacy_length,
                harness.workspace.data(), harness.workspace.size());
        CHECK(status == TrustedRole1MigrationPlanStatus::IntentFailure ||
              status == TrustedRole1MigrationPlanStatus::Quarantined);
        CHECK_EQ(harness.roots.write_calls, root_writes);
        CHECK_EQ(harness.journal.write_calls, journal_writes);
    }

    Role1CutoverHarness drift;
    CHECK(drift.initialize());
    CHECK_EQ(drift.firstArm(),
             TrustedRole1MigrationPlanStatus::PeerReplicationRequired);
    MigrationRuntimeEvidence runtime;
    V5LoadedCapsuleEvidence capsule;
    CHECK(drift.issueRuntime(runtime));
    CHECK(drift.issueCapsule(capsule));
    drift.verifier.hook = driftIntentObservation;
    drift.verifier.hook_context = &drift;
    const size_t root_writes = drift.roots.write_calls;
    const size_t journal_writes = drift.journal.write_calls;
    const TrustedRole1MigrationPlanStatus drift_status =
        drift.coordinator->replicateCutoverArmedPeer(
            *drift.authority, drift.roots, drift.journal, drift.record,
            drift.metadata, *drift.intent, drift.intent_blobs, runtime,
            capsule, drift.legacy_image.data(), drift.legacy_length,
            drift.workspace.data(), drift.workspace.size());
    CHECK(drift_status != TrustedRole1MigrationPlanStatus::Ok);
    CHECK_EQ(drift.roots.write_calls, root_writes);
    CHECK_EQ(drift.journal.write_calls, journal_writes);
    return true;
}

enum class PeerCut : uint8_t {
    PreparedWrite = 0,
    PreparedReadback,
    RootWrite,
    RootReadback,
    CompletedWrite,
    CompletedReadback,
    CompletedMirrorWrite,
    CompletedMirrorReadback,
};

bool testFirstArmPowerCuts() {
    const PeerCut cuts[] = {
        PeerCut::PreparedWrite,
        PeerCut::PreparedReadback,
        PeerCut::RootWrite,
        PeerCut::RootReadback,
        PeerCut::CompletedWrite,
        PeerCut::CompletedReadback,
        PeerCut::CompletedMirrorWrite,
        PeerCut::CompletedMirrorReadback,
    };
    for (PeerCut cut : cuts) {
        Role1CutoverHarness harness;
        CHECK(harness.initialize());
        const size_t next_journal_write = harness.journal.write_calls + 1U;
        const size_t next_root_write = harness.roots.write_calls + 1U;
        switch (cut) {
            case PeerCut::PreparedWrite:
                harness.journal.tear_on_write_call = next_journal_write;
                break;
            case PeerCut::PreparedReadback:
                harness.journal.fail_readback_on_write_call =
                    next_journal_write;
                break;
            case PeerCut::RootWrite:
                harness.roots.tear_on_write_call = next_root_write;
                break;
            case PeerCut::RootReadback:
                harness.roots.fail_readback_on_write_call = next_root_write;
                break;
            case PeerCut::CompletedWrite:
                harness.journal.tear_on_write_call = next_journal_write + 1U;
                break;
            case PeerCut::CompletedReadback:
                harness.journal.fail_readback_on_write_call =
                    next_journal_write + 1U;
                break;
            case PeerCut::CompletedMirrorWrite:
                harness.journal.tear_on_write_call = next_journal_write + 2U;
                break;
            case PeerCut::CompletedMirrorReadback:
                harness.journal.fail_readback_on_write_call =
                    next_journal_write + 2U;
                break;
        }
        const TrustedRole1MigrationPlanStatus interrupted =
            harness.firstArm();
        CHECK(interrupted ==
                  TrustedRole1MigrationPlanStatus::PeerReplicationRequired ||
              interrupted == TrustedRole1MigrationPlanStatus::RecoveryRequired ||
              interrupted == TrustedRole1MigrationPlanStatus::AuthorityFailure);
        harness.journal.tear_on_write_call = 0;
        harness.journal.fail_readback_on_write_call = 0;
        harness.journal.pending_failed_read_slot = -1;
        harness.roots.tear_on_write_call = 0;
        harness.roots.fail_readback_on_write_call = 0;
        harness.roots.pending_failed_read_slot = -1;
        CHECK(harness.reboot());
        if (harness.record.phase == MigrationPhase::RescueVerified) {
            CHECK_EQ(harness.firstArm(),
                     TrustedRole1MigrationPlanStatus::PeerReplicationRequired);
        }
        CHECK_EQ(harness.record.phase, MigrationPhase::CutoverArmed);
        CHECK_EQ(harness.record.record_generation, 4U);
        CHECK(!harness.authority->bothSlotsAtLeastArmed());
        CHECK_EQ(harness.replicateFresh(),
                 TrustedRole1MigrationPlanStatus::Ok);
        CHECK(harness.reboot());
        CHECK(harness.authority->bothSlotsAtLeastArmed());
        CHECK_EQ(harness.record.record_generation, 5U);
    }
    return true;
}

bool testPeerReplicationPowerCuts() {
    const PeerCut cuts[] = {
        PeerCut::PreparedWrite,
        PeerCut::PreparedReadback,
        PeerCut::RootWrite,
        PeerCut::RootReadback,
        PeerCut::CompletedWrite,
        PeerCut::CompletedReadback,
        PeerCut::CompletedMirrorWrite,
        PeerCut::CompletedMirrorReadback,
    };
    for (PeerCut cut : cuts) {
        Role1CutoverHarness harness;
        CHECK(harness.initialize());
        CHECK_EQ(harness.firstArm(),
                 TrustedRole1MigrationPlanStatus::PeerReplicationRequired);
        const size_t next_journal_write = harness.journal.write_calls + 1U;
        const size_t next_root_write = harness.roots.write_calls + 1U;
        switch (cut) {
            case PeerCut::PreparedWrite:
                harness.journal.tear_on_write_call = next_journal_write;
                break;
            case PeerCut::PreparedReadback:
                harness.journal.fail_readback_on_write_call =
                    next_journal_write;
                break;
            case PeerCut::RootWrite:
                harness.roots.tear_on_write_call = next_root_write;
                break;
            case PeerCut::RootReadback:
                harness.roots.fail_readback_on_write_call = next_root_write;
                break;
            case PeerCut::CompletedWrite:
                harness.journal.tear_on_write_call = next_journal_write + 1U;
                break;
            case PeerCut::CompletedReadback:
                harness.journal.fail_readback_on_write_call =
                    next_journal_write + 1U;
                break;
            case PeerCut::CompletedMirrorWrite:
                harness.journal.tear_on_write_call = next_journal_write + 2U;
                break;
            case PeerCut::CompletedMirrorReadback:
                harness.journal.fail_readback_on_write_call =
                    next_journal_write + 2U;
                break;
        }
        const TrustedRole1MigrationPlanStatus interrupted =
            harness.replicateFresh();
        CHECK(interrupted == TrustedRole1MigrationPlanStatus::Ok ||
              interrupted == TrustedRole1MigrationPlanStatus::AlreadyComplete ||
              interrupted == TrustedRole1MigrationPlanStatus::RecoveryRequired ||
              interrupted == TrustedRole1MigrationPlanStatus::AuthorityFailure);
        harness.journal.tear_on_write_call = 0;
        harness.journal.fail_readback_on_write_call = 0;
        harness.journal.pending_failed_read_slot = -1;
        harness.roots.tear_on_write_call = 0;
        harness.roots.fail_readback_on_write_call = 0;
        harness.roots.pending_failed_read_slot = -1;
        CHECK(harness.reboot());
        if (!harness.authority->bothSlotsAtLeastArmed()) {
            const TrustedRole1MigrationPlanStatus retry =
                harness.replicateFresh();
            CHECK(retry == TrustedRole1MigrationPlanStatus::Ok ||
                  retry == TrustedRole1MigrationPlanStatus::AlreadyComplete);
        }
        CHECK(harness.reboot());
        CHECK(harness.authority->bothSlotsAtLeastArmed());
        CHECK_EQ(harness.record.phase, MigrationPhase::CutoverArmed);
        CHECK_EQ(harness.record.record_generation, 5U);
        MigrationOperationalIntentEvidence stable_intent;
        CHECK_EQ(harness.intent->loadForAuthority(
                     harness.intent_blobs, harness.record.board_id,
                     harness.record.board_epoch, harness.record,
                     harness.metadata, stable_intent),
                 MigrationOperationalIntentStatus::Ok);
        CHECK(stable_intent.valid());
    }
    return true;
}

} // namespace

int main() {
    struct TestCase {
        const char *name;
        bool (*run)();
    };
    const TestCase tests[] = {
        {"dormant owner has no mutation without caller",
         testDormantOwnerDoesNotMutateWithoutAuthenticatedCaller},
        {"signed role2 install and reboot readback",
         testSignedRole2InstallAndRecovery},
        {"installer faults fail closed", testInstallerFaultsFailClosed},
        {"production owner artifact entry",
         testProductionOwnerArtifactEntry},
        {"checkpoint codec/tamper", testCheckpointCodecAndTamper},
        {"checkpoint selected reread rejects zero-tail truncation",
         testCheckpointSelectedRereadRejectsZeroTailTruncation},
        {"checkpoint power cuts/reentry", testCheckpointPowerCutsAndReentry},
        {"checkpoint divergent/gap/reentrant",
         testCheckpointDivergenceGapAndReentrantWrite},
        {"canonical transport snapshot rejects tuple-preserving drift",
         testCanonicalTransportSnapshotEqualityRejectsTuplePreservingDrift},
        {"canonical fresh-attempt successor and drift rejection",
         testCanonicalFreshAttemptTransitionBindsOnlyJournalSuccessor},
        {"phase12 boot binding stage and mismatch matrix",
         testRescueValidationBootBindingMatrix},
        {"canonical phase12 OTA snapshot covers schema2 field groups",
         testCanonicalOtaSnapshotEqualityCoversEverySchema2FieldGroup},
        {"phase12 boot authorization exact one-shot instance binding",
         testBootRetryAuthorizationIsExactOneShotAndInstanceBound},
        {"parked terminal acceptance and exact NONE idempotence",
         testParkedTerminalAcceptanceAndExactNoneIdempotence},
        {"parked terminal authority cut recovery",
         testParkedTerminalAuthorityCutRequiresFreshProofThenRecovers},
        {"parked terminal RV retry and ambiguous store",
         testParkedTerminalRvParkedRetryAndAmbiguousStore},
        {"parked terminal tamper and wrong NONE generation",
         testParkedTerminalTamperAndWrongNoneGenerationFailClosed},
        {"typed first-arm peer and forbid recovery",
         testTypedFirstArmPeerAndForbidRecovery},
        {"lifecycle immutable lineage tamper quarantines",
         testLifecycleLineageTamperQuarantines},
        {"peer intent tamper and serial drift",
         testPeerIntentTamperAndSerialDrift},
        {"first-arm power cuts", testFirstArmPowerCuts},
        {"peer replication power cuts", testPeerReplicationPowerCuts},
    };
    for (const TestCase &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "FAILED: %s\n", test.name);
            return 1;
        }
        printf("PASS: %s\n", test.name);
    }
    printf("All trusted Role-1 migration-plan tests passed.\n");
    return 0;
}
