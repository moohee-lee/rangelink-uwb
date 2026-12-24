#include "test_support.h"

#include <string.h>

#include <type_traits>
#include <vector>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/ota_image_descriptor.h"
#include "rangelink_production/role1_migration_runtime.h"

using namespace rangelink::core;
using namespace rangelink::production;

namespace {

static_assert(!std::is_copy_constructible<
                  ProductionRole1MigrationRuntimeFacade>::value,
              "role-1 migration runtime must not be copyable");
static_assert(kRole1MigrationMaximumChunkBytes == 2048,
              "production Role-1 chunks must remain bounded to 2048 bytes");

void fillBytes(uint8_t *bytes, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        bytes[index] = static_cast<uint8_t>(seed + index * 7U);
    }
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

Role1MigrationAuthenticatedSessionBinding sessionBinding(uint8_t seed) {
    Role1MigrationAuthenticatedSessionBinding binding = {};
    fillBytes(binding.board_id.bytes, sizeof(binding.board_id.bytes), seed);
    fillBytes(binding.pairing_credential_id.bytes,
              sizeof(binding.pairing_credential_id.bytes),
              static_cast<uint8_t>(seed + 31U));
    fillBytes(binding.session_nonce.bytes,
              sizeof(binding.session_nonce.bytes),
              static_cast<uint8_t>(seed + 71U));
    binding.credential_key_id = static_cast<uint32_t>(100U + seed);
    binding.credential_epoch = 200U + seed;
    binding.session_serial = 300U + seed;
    return binding;
}

RequestId operationId(uint8_t seed) {
    RequestId output = {};
    fillBytes(output.bytes, sizeof(output.bytes), seed);
    return output;
}

bool bindingEqual(
    const Role1MigrationAuthenticatedSessionBinding &left,
    const Role1MigrationAuthenticatedSessionBinding &right
) {
    return memcmp(&left, &right, sizeof(left)) == 0;
}

struct RuntimeFixture {
    std::vector<uint8_t> image;
    OtaImageDescriptor descriptor = {};
    Role1RescueInstallPlan plan = {};
    uint8_t encoded_manifest[kOtaManifestV2Bytes] = {};
};

bool makeRuntimeFixture(RuntimeFixture &fixture) {
    fixture = RuntimeFixture{};
    fixture.descriptor.role = OtaImageRole::V5RescueMigrator;
    fixture.descriptor.reader_abi = kRangeLinkOtaReaderAbi;
    fixture.descriptor.writer_schema = kPersistentSchemaVersionV4;
    fixture.descriptor.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    fixture.descriptor.journal_abi = kRangeLinkOtaJournalAbi;
    fixture.descriptor.authority_abi = kRangeLinkMigrationAuthorityAbi;
    fixture.descriptor.feature_mask = 0;
    fixture.descriptor.software_version = 11;
    fixture.descriptor.secure_version = 5;
    memcpy(fixture.descriptor.product_id, kRangeLinkOtaProductId, 16);
    uint8_t encoded_descriptor[kOtaImageDescriptorBytes] = {};
    if (encodeOtaImageDescriptor(
            fixture.descriptor, encoded_descriptor) !=
            OtaImageDescriptorStatus::Ok) return false;
    fixture.image.assign(512, 0xA5);
    memcpy(fixture.image.data() + 96, encoded_descriptor,
           sizeof(encoded_descriptor));
    CryptoProvider::secureZero(
        encoded_descriptor, sizeof(encoded_descriptor));

    OtaManifestV2 &manifest = fixture.plan.signed_manifest;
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
    if (!hashBytes(fixture.image.data(), fixture.image.size(),
                   manifest.image_digest)) return false;
    manifest.reader_abi = kRangeLinkOtaReaderAbi;
    manifest.writer_schema = kPersistentSchemaVersionV4;
    manifest.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    manifest.journal_abi = kRangeLinkOtaJournalAbi;
    manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;
    manifest.feature_mask = 0;

    uint8_t private_key[32] = {};
    uint8_t public_key[65] = {};
    if (CryptoProvider::generateP256KeyPair(
            private_key, public_key) != CryptoStatus::Ok ||
        !signManifest(manifest, private_key)) {
        CryptoProvider::secureZero(private_key, sizeof(private_key));
        CryptoProvider::secureZero(public_key, sizeof(public_key));
        return false;
    }
    CryptoProvider::secureZero(private_key, sizeof(private_key));

    OtaV2VerificationContext &context = fixture.plan.verification_context;
    fillBytes(context.base.board_id.bytes,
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
    context.allowed_feature_mask = 0;

    OtaImageContract &source = fixture.plan.compatibility_source;
    memcpy(source.product_id, kRangeLinkOtaProductId, 16);
    source.role = OtaImageRole::CompatibilityOperational;
    source.reader_abi = kRangeLinkOtaReaderAbi;
    source.writer_schema = kPersistentSchemaVersionV4;
    source.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    source.journal_abi = kRangeLinkOtaJournalAbi;
    source.authority_abi = kRangeLinkMigrationAuthorityAbi;
    source.feature_mask = 0;
    if (!canonicalOtaPartitionIdentity(OtaImageSlot::Ota0,
                                       source.partition)) return false;
    source.image_size = 448;
    source.verified_image_length = source.image_size;
    source.software_version = 10;
    source.secure_version = 5;
    fillBytes(source.image_digest, sizeof(source.image_digest), 0x31);
    fixture.plan.source_minimum_secure_version = 5;
    fixture.plan.persistent_state_generation = 7;
    fixture.plan.persistent_state_installed_software_version = 10;
    fillBytes(fixture.plan.persistent_state_digest,
              sizeof(fixture.plan.persistent_state_digest), 0x41);
    return encodeOtaManifestV2(
        manifest, fixture.encoded_manifest) == OtaStatus::Ok;
}

class FakeRole1Platform final : public Role1RescueInstallerPlatformOps {
public:
    OtaPartitionIdentity running = {
        OtaImageSlot::Ota0, kCanonicalOta0Address,
        kCanonicalOtaPartitionBytes};
    OtaPartitionIdentity target = {
        OtaImageSlot::Ota1, kCanonicalOta1Address,
        kCanonicalOtaPartitionBytes};
    OtaImageDescriptor descriptor = {};
    std::vector<uint8_t> flashed;
    std::vector<uint32_t> write_offsets;
    uint32_t expected_length = 0;
    size_t begin_calls = 0;
    size_t write_calls = 0;
    size_t finish_calls = 0;
    size_t abort_calls = 0;
    size_t readback_calls = 0;
    size_t reserve_calls = 0;
    size_t arm_calls = 0;
    bool flash_active = false;
    bool reserved = false;
    bool armed = false;
    bool fail_write = false;
    bool fail_finish = false;
    bool fail_readback = false;

    bool observeRunningPartition(OtaPartitionIdentity &output) override {
        output = running;
        return true;
    }

    bool reserveFlash(
        const OtaPartitionIdentity &selected,
        uint32_t exact_image_length
    ) override {
        ++reserve_calls;
        if (reserved || flash_active) return false;
        target = selected;
        expected_length = exact_image_length;
        reserved = true;
        return true;
    }

    bool beginFlash(
        const OtaPartitionIdentity &selected,
        uint32_t exact_image_length
    ) override {
        ++begin_calls;
        if (!reserved) return false;
        target = selected;
        expected_length = exact_image_length;
        flashed.clear();
        write_offsets.clear();
        flash_active = true;
        return true;
    }

    bool armFlashMutation(const OtaPartitionIdentity &source) override {
        ++arm_calls;
        if (!flash_active || armed || source.slot != running.slot) return false;
        armed = true;
        return true;
    }

    bool writeFlash(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) override {
        ++write_calls;
        write_offsets.push_back(offset);
        if (fail_write || !flash_active || !armed || bytes == nullptr ||
            offset != flashed.size()) return false;
        flashed.insert(flashed.end(), bytes, bytes + length);
        return true;
    }

    bool finishFlash(uint8_t streaming_sha256[32]) override {
        ++finish_calls;
        if (fail_finish || !flash_active || flashed.size() != expected_length ||
            !hashBytes(flashed.data(), flashed.size(), streaming_sha256)) {
            return false;
        }
        flash_active = false;
        reserved = false;
        armed = false;
        return true;
    }

    void abortFlash() override {
        if (flash_active) {
            ++abort_calls;
            flash_active = false;
        }
        reserved = false;
        armed = false;
    }

    bool fullReadback(
        const OtaPartitionIdentity &selected,
        uint32_t exact_image_length,
        Role1RescueFullReadbackEvidence &output
    ) override {
        ++readback_calls;
        memset(&output, 0, sizeof(output));
        if (fail_readback || selected.slot != target.slot ||
            selected.address != target.address ||
            selected.size != target.size || flashed.size() != exact_image_length) {
            return false;
        }
        output.partition = selected;
        output.image_length = exact_image_length;
        if (!hashBytes(flashed.data(), flashed.size(), output.image_sha256)) {
            return false;
        }
        output.descriptor = descriptor;
        output.valid_descriptor_count = 1;
        return true;
    }
};

class FakeLocalContinuation final : public Role1MigrationLocalContinuation {
public:
    explicit FakeLocalContinuation(const RuntimeFixture &fixture)
        : plan(fixture.plan) {}

    Role1RescueInstallPlan plan;
    Role1MigrationAuthenticatedSessionBinding expected_binding = {};
    RequestId expected_operation = {};
    Role1MigrationContinuationStatus derive_status =
        Role1MigrationContinuationStatus::Ok;
    Role1MigrationContinuationStatus publish_status =
        Role1MigrationContinuationStatus::Ok;
    size_t derive_calls = 0;
    size_t prepare_calls = 0;
    size_t publish_calls = 0;
    size_t abort_calls = 0;
    bool mutate_manifest = false;
    bool reboot_retry = false;
    uint8_t volatile_secret[32] = {};

    bool secretZeroized() const {
        uint8_t aggregate = 0;
        for (uint8_t byte : volatile_secret) {
            aggregate = static_cast<uint8_t>(aggregate | byte);
        }
        return aggregate == 0;
    }

    Role1MigrationContinuationStatus deriveSignedRescueInstallPlan(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &operation_id,
        const OtaManifestV2 &signed_manifest,
        Role1RescueInstallPlan &output
    ) override {
        ++derive_calls;
        memset(volatile_secret, 0xA5, sizeof(volatile_secret));
        if (!bindingEqual(binding, expected_binding) ||
            memcmp(operation_id.bytes, expected_operation.bytes,
                   sizeof(operation_id.bytes)) != 0 ||
            memcmp(signed_manifest.signature, plan.signed_manifest.signature,
                   sizeof(signed_manifest.signature)) != 0) {
            return Role1MigrationContinuationStatus::AuthenticationRejected;
        }
        if (derive_status != Role1MigrationContinuationStatus::Ok) {
            return derive_status;
        }
        output = plan;
        if (mutate_manifest) output.signed_manifest.image_digest[0] ^= 1U;
        return Role1MigrationContinuationStatus::Ok;
    }

    Role1MigrationContinuationStatus prepareRescueInstallPublication(
        const RequestId &operation_id,
        ProductionRole1MigrationPlanOwner &owner
    ) override {
        ++prepare_calls;
        if (memcmp(operation_id.bytes, expected_operation.bytes,
                   sizeof(operation_id.bytes)) != 0 ||
            !owner.bindRescueTargetWriteIntentForTesting(reboot_retry)) {
            return Role1MigrationContinuationStatus::InvalidState;
        }
        return Role1MigrationContinuationStatus::Ok;
    }

    Role1MigrationContinuationStatus publishVerifiedRescueInstall(
        const RequestId &operation_id,
        ProductionRole1MigrationPlanOwner &owner
    ) override {
        ++publish_calls;
        if (memcmp(operation_id.bytes, expected_operation.bytes,
                   sizeof(operation_id.bytes)) != 0) {
            return Role1MigrationContinuationStatus::InvalidState;
        }
        if (publish_status != Role1MigrationContinuationStatus::Ok) {
            return publish_status;
        }
        // Simulates the trusted coordinator consuming the one-shot evidence.
        owner.abortArtifactDelivery();
        CryptoProvider::secureZero(
            volatile_secret, sizeof(volatile_secret));
        return Role1MigrationContinuationStatus::Ok;
    }

    void abortRole1Migration(const RequestId &) override {
        ++abort_calls;
        CryptoProvider::secureZero(
            volatile_secret, sizeof(volatile_secret));
    }
};

std::vector<uint8_t> frame(
    Role1MigrationFrameType type,
    uint32_t sequence,
    const uint8_t *payload,
    size_t payload_length
) {
    std::vector<uint8_t> output(
        kRole1MigrationFrameHeaderBytes + payload_length);
    if (!encodeRole1MigrationFrameHeader(
            type, sequence, payload_length, output.data())) return {};
    if (payload_length != 0) {
        memcpy(output.data() + kRole1MigrationFrameHeaderBytes,
               payload, payload_length);
    }
    return output;
}

bool openFixture(
    ProductionRole1MigrationRuntimeFacade &runtime,
    FakeLocalContinuation &continuation,
    const RuntimeFixture &fixture,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const RequestId &operation,
    uint64_t now_ms = 1
) {
    continuation.expected_binding = binding;
    continuation.expected_operation = operation;
    return runtime.openAuthenticated(
        binding, operation, fixture.encoded_manifest,
        sizeof(fixture.encoded_manifest), now_ms) ==
        Role1MigrationRuntimeStatus::Ok;
}

bool testHappyPathAndExactOffsets(const RuntimeFixture &fixture) {
    FakeRole1Platform platform;
    platform.descriptor = fixture.descriptor;
    ProductionRole1MigrationPlanOwner owner(platform);
    FakeLocalContinuation continuation(fixture);
    ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
    const auto binding = sessionBinding(1);
    const auto operation = operationId(1);
    RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
    RL_CHECK_EQ(runtime.state(), Role1MigrationRuntimeState::Streaming);
    RL_CHECK_EQ(platform.readback_calls, 1U);
    RL_CHECK_EQ(platform.begin_calls, 1U);

    const std::vector<uint8_t> first = frame(
        Role1MigrationFrameType::ImageChunk, 0,
        fixture.image.data(), 211);
    const std::vector<uint8_t> second = frame(
        Role1MigrationFrameType::ImageChunk, 1,
        fixture.image.data() + 211, fixture.image.size() - 211);
    const std::vector<uint8_t> finish = frame(
        Role1MigrationFrameType::Finish, 2, nullptr, 0);
    std::vector<uint8_t> stream;
    stream.insert(stream.end(), first.begin(), first.end());
    stream.insert(stream.end(), second.begin(), second.end());
    stream.insert(stream.end(), finish.begin(), finish.end());
    size_t consumed = 0;
    RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                    binding, stream.data(), stream.size(), 2, consumed),
                Role1MigrationRuntimeStatus::Completed);
    RL_CHECK_EQ(consumed, stream.size());
    RL_CHECK_EQ(platform.write_offsets.size(), 2U);
    RL_CHECK_EQ(platform.write_offsets[0], 0U);
    RL_CHECK_EQ(platform.write_offsets[1], 211U);
    RL_CHECK_EQ(platform.abort_calls, 0U);
    RL_CHECK_EQ(continuation.publish_calls, 1U);
    RL_CHECK_EQ(continuation.prepare_calls, 1U);
    RL_CHECK(continuation.secretZeroized());
    RL_CHECK_EQ(runtime.state(), Role1MigrationRuntimeState::Terminal);
    Role1MigrationTerminalResult terminal = {};
    RL_CHECK(runtime.terminalResult(terminal));
    RL_CHECK_EQ(terminal.status, Role1MigrationRuntimeStatus::Completed);
    RL_CHECK_EQ(terminal.expected_image_bytes, fixture.image.size());
    RL_CHECK_EQ(terminal.received_image_bytes, fixture.image.size());
    RL_CHECK_EQ(terminal.completion_provenance,
                Role1MigrationCompletionProvenance::Streamed);
    RL_CHECK(!terminal.recovered_from_full_readback);
    RL_CHECK(runtime.volatileBuffersZeroizedForTesting());
    consumed = 99;
    RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                    binding, finish.data(), finish.size(), 3, consumed),
                Role1MigrationRuntimeStatus::AlreadyTerminal);
    RL_CHECK_EQ(consumed, 0U);
    return true;
}

bool testAuthSequenceAndFreshSessionRules(const RuntimeFixture &fixture) {
    FakeRole1Platform platform;
    platform.descriptor = fixture.descriptor;
    ProductionRole1MigrationPlanOwner owner(platform);
    FakeLocalContinuation continuation(fixture);
    ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
    Role1MigrationAuthenticatedSessionBinding invalid = {};
    const auto operation = operationId(9);
    RL_CHECK_EQ(runtime.openAuthenticated(
                    invalid, operation, fixture.encoded_manifest,
                    sizeof(fixture.encoded_manifest), 1),
                Role1MigrationRuntimeStatus::AuthenticationRejected);
    RL_CHECK_EQ(continuation.derive_calls, 0U);
    RL_CHECK_EQ(platform.begin_calls, 0U);

    const auto binding = sessionBinding(9);
    RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
    const auto wrong = sessionBinding(10);
    const std::vector<uint8_t> chunk = frame(
        Role1MigrationFrameType::ImageChunk, 0,
        fixture.image.data(), 32);
    size_t consumed = 0;
    RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                    wrong, chunk.data(), chunk.size(), 2, consumed),
                Role1MigrationRuntimeStatus::WrongSession);
    RL_CHECK_EQ(platform.write_calls, 0U);
    RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                    binding, chunk.data(), chunk.size(), 3, consumed),
                Role1MigrationRuntimeStatus::Ok);
    RL_CHECK_EQ(platform.write_calls, 1U);
    RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                    binding, chunk.data(), chunk.size(), 4, consumed),
                Role1MigrationRuntimeStatus::ProtocolFault);
    RL_CHECK_EQ(runtime.state(), Role1MigrationRuntimeState::Faulted);
    RL_CHECK_EQ(platform.abort_calls, 1U);
    RL_CHECK_EQ(continuation.abort_calls, 1U);
    RL_CHECK(continuation.secretZeroized());
    RL_CHECK(runtime.volatileBuffersZeroizedForTesting());

    continuation.expected_operation = operationId(10);
    RL_CHECK_EQ(runtime.openAuthenticated(
                    binding, continuation.expected_operation,
                    fixture.encoded_manifest,
                    sizeof(fixture.encoded_manifest), 5),
                Role1MigrationRuntimeStatus::ReplayRejected);
    const auto fresh_binding = sessionBinding(11);
    RL_CHECK_EQ(runtime.openAuthenticated(
                    fresh_binding, operation, fixture.encoded_manifest,
                    sizeof(fixture.encoded_manifest), 5),
                Role1MigrationRuntimeStatus::ReplayRejected);
    continuation.expected_binding = fresh_binding;
    RL_CHECK_EQ(runtime.openAuthenticated(
                    fresh_binding, continuation.expected_operation,
                    fixture.encoded_manifest,
                    sizeof(fixture.encoded_manifest), 5),
                Role1MigrationRuntimeStatus::InstallerFailure);
    RL_CHECK(owner.rescueArtifactRecoveryRestartRequired());
    RL_CHECK_EQ(platform.begin_calls, 1U);
    RL_CHECK_EQ(platform.write_offsets.size(), 1U);
    RL_CHECK_EQ(platform.write_offsets[0], 0U);
    RL_CHECK_EQ(platform.abort_calls, 1U);
    return true;
}

bool testBoundsTimeoutAndAbortOnce(const RuntimeFixture &fixture) {
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(20);
        const auto operation = operationId(20);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        const std::vector<uint8_t> finish = frame(
            Role1MigrationFrameType::Finish, 0, nullptr, 0);
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, finish.data(), finish.size(), 2, consumed),
                    Role1MigrationRuntimeStatus::SizeExceeded);
        RL_CHECK_EQ(platform.abort_calls, 1U);
        RL_CHECK_EQ(continuation.abort_calls, 1U);
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(21);
        const auto operation = operationId(21);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        std::vector<uint8_t> whole = frame(
            Role1MigrationFrameType::ImageChunk, 0,
            fixture.image.data(), fixture.image.size());
        std::vector<uint8_t> extra = frame(
            Role1MigrationFrameType::ImageChunk, 1,
            fixture.image.data(), 1);
        whole.insert(whole.end(), extra.begin(), extra.end());
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, whole.data(), whole.size(), 2, consumed),
                    Role1MigrationRuntimeStatus::SizeExceeded);
        RL_CHECK_EQ(platform.write_calls, 1U);
        RL_CHECK_EQ(platform.abort_calls, 1U);
        RL_CHECK_EQ(continuation.abort_calls, 1U);
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(22);
        const auto operation = operationId(22);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        const std::vector<uint8_t> chunk = frame(
            Role1MigrationFrameType::ImageChunk, 1,
            fixture.image.data(), 16);
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, chunk.data(), chunk.size(), 2, consumed),
                    Role1MigrationRuntimeStatus::ProtocolFault);
        RL_CHECK_EQ(platform.write_calls, 0U);
        RL_CHECK_EQ(platform.abort_calls, 1U);
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(23);
        const auto operation = operationId(23);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        const std::vector<uint8_t> chunk = frame(
            Role1MigrationFrameType::ImageChunk, 0,
            fixture.image.data(), 16);
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, chunk.data(), 8, 2, consumed),
                    Role1MigrationRuntimeStatus::Ok);
        RL_CHECK_EQ(consumed, 8U);
        RL_CHECK_EQ(runtime.tick(10001),
                    Role1MigrationRuntimeStatus::DeadlineExceeded);
        RL_CHECK_EQ(platform.abort_calls, 1U);
        RL_CHECK_EQ(continuation.abort_calls, 1U);
        RL_CHECK(runtime.volatileBuffersZeroizedForTesting());
        RL_CHECK(runtime.recoveryRestartRequired());
        RL_CHECK(!owner.rescueArtifactTargetWriteIntentReady());
        RL_CHECK_EQ(runtime.tick(10002),
                    Role1MigrationRuntimeStatus::DeadlineExceeded);
        RL_CHECK_EQ(platform.abort_calls, 1U);
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        platform.fail_write = true;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(24);
        const auto operation = operationId(24);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        const std::vector<uint8_t> chunk = frame(
            Role1MigrationFrameType::ImageChunk, 0,
            fixture.image.data(), 16);
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, chunk.data(), chunk.size(), 2, consumed),
                    Role1MigrationRuntimeStatus::InstallerFailure);
        // The installer aborts its flash handle; the facade does not retry the
        // failed write and its cleanup cannot abort the already-closed handle.
        RL_CHECK_EQ(platform.write_calls, 1U);
        RL_CHECK_EQ(platform.abort_calls, 1U);
        RL_CHECK_EQ(continuation.abort_calls, 1U);
        RL_CHECK(runtime.recoveryRestartRequired());
        RL_CHECK(!owner.rescueArtifactTargetWriteIntentReady());
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        platform.fail_finish = true;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(241);
        const auto operation = operationId(241);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        const std::vector<uint8_t> image = frame(
            Role1MigrationFrameType::ImageChunk, 0,
            fixture.image.data(), fixture.image.size());
        const std::vector<uint8_t> finish = frame(
            Role1MigrationFrameType::Finish, 1, nullptr, 0);
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, image.data(), image.size(), 2, consumed),
                    Role1MigrationRuntimeStatus::Ok);
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, finish.data(), finish.size(), 3, consumed),
                    Role1MigrationRuntimeStatus::InstallerFailure);
        RL_CHECK_EQ(platform.finish_calls, 1U);
        RL_CHECK(runtime.recoveryRestartRequired());
        RL_CHECK(!owner.rescueArtifactTargetWriteIntentReady());
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        platform.fail_readback = true;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(242);
        const auto operation = operationId(242);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        const std::vector<uint8_t> image = frame(
            Role1MigrationFrameType::ImageChunk, 0,
            fixture.image.data(), fixture.image.size());
        const std::vector<uint8_t> finish = frame(
            Role1MigrationFrameType::Finish, 1, nullptr, 0);
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, image.data(), image.size(), 2, consumed),
                    Role1MigrationRuntimeStatus::Ok);
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, finish.data(), finish.size(), 3, consumed),
                    Role1MigrationRuntimeStatus::InstallerFailure);
        RL_CHECK_EQ(platform.finish_calls, 1U);
        // One mutation-free pre-stream readback miss retains the reservation;
        // the second call is the post-esp_ota_end full readback failure.
        RL_CHECK_EQ(platform.readback_calls, 2U);
        RL_CHECK(runtime.recoveryRestartRequired());
        RL_CHECK(!owner.rescueArtifactTargetWriteIntentReady());
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(25);
        const auto operation = operationId(25);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        const std::vector<uint8_t> image = frame(
            Role1MigrationFrameType::ImageChunk, 0,
            fixture.image.data(), fixture.image.size());
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, image.data(), image.size(), 2, consumed),
                    Role1MigrationRuntimeStatus::Ok);
        std::vector<uint8_t> finish_with_trailing = frame(
            Role1MigrationFrameType::Finish, 1, nullptr, 0);
        finish_with_trailing.push_back(0xA5);
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, finish_with_trailing.data(),
                        finish_with_trailing.size(), 3, consumed),
                    Role1MigrationRuntimeStatus::ProtocolFault);
        RL_CHECK_EQ(continuation.publish_calls, 0U);
        RL_CHECK_EQ(platform.finish_calls, 0U);
        RL_CHECK_EQ(platform.abort_calls, 1U);
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(26);
        const auto operation = operationId(26);
        RL_CHECK(openFixture(runtime, continuation, fixture, binding, operation));
        // Complete frames keep the 10-second idle lease alive, but can never
        // extend the fixed 15-minute absolute deadline.
        for (uint32_t sequence = 0; sequence < 100; ++sequence) {
            const std::vector<uint8_t> one_byte = frame(
                Role1MigrationFrameType::ImageChunk, sequence,
                fixture.image.data() + sequence, 1);
            size_t consumed = 0;
            RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                            binding, one_byte.data(), one_byte.size(),
                            static_cast<uint64_t>(sequence + 1U) * 9000U,
                            consumed),
                        Role1MigrationRuntimeStatus::Ok);
        }
        RL_CHECK_EQ(runtime.tick(900001),
                    Role1MigrationRuntimeStatus::DeadlineExceeded);
        RL_CHECK_EQ(platform.write_calls, 100U);
        RL_CHECK_EQ(platform.abort_calls, 1U);
        RL_CHECK_EQ(continuation.abort_calls, 1U);
    }
    const Role1MigrationRuntimeConfig defaults =
        Role1MigrationRuntimeConfig::secureDefaults();
    RL_CHECK_EQ(defaults.stream_idle_timeout_ms, 10000U);
    RL_CHECK_EQ(defaults.absolute_timeout_ms, 15U * 60U * 1000U);
    RL_CHECK_EQ(defaults.maximum_chunk_bytes, 2048U);
    uint8_t oversized_header[kRole1MigrationFrameHeaderBytes] = {};
    RL_CHECK(!encodeRole1MigrationFrameHeader(
        Role1MigrationFrameType::ImageChunk, 0, 2049,
        oversized_header));
    return true;
}

bool testManifestBoundaryAndPowerLossRecovery(const RuntimeFixture &fixture) {
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        continuation.derive_status =
            Role1MigrationContinuationStatus::AlreadyComplete;
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(29);
        const auto operation = operationId(29);
        continuation.expected_binding = binding;
        continuation.expected_operation = operation;
        RL_CHECK_EQ(runtime.openAuthenticated(
                        binding, operation, fixture.encoded_manifest,
                        sizeof(fixture.encoded_manifest), 1),
                    Role1MigrationRuntimeStatus::Completed);
        Role1MigrationTerminalResult terminal = {};
        RL_CHECK(runtime.terminalResult(terminal));
        RL_CHECK_EQ(terminal.completion_provenance,
                    Role1MigrationCompletionProvenance::
                        PreviouslyCompleted);
        RL_CHECK_EQ(terminal.received_image_bytes, 0U);
        RL_CHECK(!terminal.recovered_from_full_readback);
        RL_CHECK_EQ(platform.begin_calls, 0U);
    }
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        continuation.mutate_manifest = true;
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(30);
        const auto operation = operationId(30);
        continuation.expected_binding = binding;
        continuation.expected_operation = operation;
        RL_CHECK_EQ(runtime.openAuthenticated(
                        binding, operation, fixture.encoded_manifest,
                        sizeof(fixture.encoded_manifest), 1),
                    Role1MigrationRuntimeStatus::FrozenRootRejected);
        RL_CHECK_EQ(platform.begin_calls, 0U);
        RL_CHECK_EQ(continuation.abort_calls, 1U);
        RL_CHECK(continuation.secretZeroized());
    }
    // Initial same-boot phase-12 publication may trust an independently
    // re-read exact target from the same freshly authenticated attempt.  It
    // releases the unused reservation and performs no mutation.
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        platform.flashed = fixture.image;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(31);
        const auto operation = operationId(31);
        continuation.expected_binding = binding;
        continuation.expected_operation = operation;
        RL_CHECK_EQ(runtime.openAuthenticated(
                        binding, operation, fixture.encoded_manifest,
                        sizeof(fixture.encoded_manifest), 4),
                    Role1MigrationRuntimeStatus::Completed);
        RL_CHECK_EQ(platform.reserve_calls, 1U);
        RL_CHECK_EQ(platform.readback_calls, 1U);
        RL_CHECK_EQ(platform.begin_calls, 0U);
        RL_CHECK_EQ(platform.arm_calls, 0U);
        RL_CHECK_EQ(platform.write_calls, 0U);
        Role1MigrationTerminalResult terminal = {};
        RL_CHECK(runtime.terminalResult(terminal));
        RL_CHECK_EQ(terminal.completion_provenance,
                    Role1MigrationCompletionProvenance::
                        FullReadbackRecovery);
        RL_CHECK(terminal.recovered_from_full_readback);
    }

    // A reboot-retry authorization never derives completion from target
    // bytes, even when those bytes already contain the exact desired image.
    // It skips recovery readback, invalidates/arms, rewrites from offset zero,
    // and only then performs full readback and publication.
    {
        FakeRole1Platform platform;
        platform.descriptor = fixture.descriptor;
        platform.flashed = fixture.image;
        ProductionRole1MigrationPlanOwner owner(platform);
        FakeLocalContinuation continuation(fixture);
        continuation.reboot_retry = true;
        ProductionRole1MigrationRuntimeFacade runtime(owner, continuation);
        const auto binding = sessionBinding(32);
        const auto operation = operationId(32);
        continuation.expected_binding = binding;
        continuation.expected_operation = operation;
        RL_CHECK_EQ(runtime.openAuthenticated(
                        binding, operation, fixture.encoded_manifest,
                        sizeof(fixture.encoded_manifest), 5),
                    Role1MigrationRuntimeStatus::Ok);
        RL_CHECK_EQ(platform.readback_calls, 0U);
        RL_CHECK_EQ(platform.begin_calls, 1U);
        RL_CHECK_EQ(platform.arm_calls, 1U);
        const std::vector<uint8_t> image = frame(
            Role1MigrationFrameType::ImageChunk, 0,
            fixture.image.data(), fixture.image.size());
        const std::vector<uint8_t> finish = frame(
            Role1MigrationFrameType::Finish, 1, nullptr, 0);
        size_t consumed = 0;
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, image.data(), image.size(), 6, consumed),
                    Role1MigrationRuntimeStatus::Ok);
        RL_CHECK_EQ(runtime.receiveAuthenticatedBytes(
                        binding, finish.data(), finish.size(), 7, consumed),
                    Role1MigrationRuntimeStatus::Completed);
        RL_CHECK_EQ(platform.write_calls, 1U);
        RL_CHECK_EQ(platform.write_offsets.size(), 1U);
        RL_CHECK_EQ(platform.write_offsets[0], 0U);
        RL_CHECK(platform.flashed == fixture.image);
        RL_CHECK_EQ(platform.readback_calls, 1U);
        Role1MigrationTerminalResult terminal = {};
        RL_CHECK(runtime.terminalResult(terminal));
        RL_CHECK_EQ(terminal.completion_provenance,
                    Role1MigrationCompletionProvenance::Streamed);
        RL_CHECK(!terminal.recovered_from_full_readback);
        RL_CHECK(runtime.volatileBuffersZeroizedForTesting());
    }
    return true;
}

bool testDisposablePreWriteTargetPolicy() {
    const Role1RescuePreWriteTargetState allowed[] = {
        Role1RescuePreWriteTargetState::NotFound,
        Role1RescuePreWriteTargetState::Undefined,
        Role1RescuePreWriteTargetState::Valid,
        Role1RescuePreWriteTargetState::Invalid,
        Role1RescuePreWriteTargetState::Aborted,
    };
    for (const Role1RescuePreWriteTargetState state : allowed) {
        RL_CHECK(role1RescuePreWriteTargetIsDisposable(state));
    }
    const Role1RescuePreWriteTargetState rejected[] = {
        Role1RescuePreWriteTargetState::New,
        Role1RescuePreWriteTargetState::PendingVerify,
        Role1RescuePreWriteTargetState::Unknown,
        Role1RescuePreWriteTargetState::IoFailure,
    };
    for (const Role1RescuePreWriteTargetState state : rejected) {
        RL_CHECK(!role1RescuePreWriteTargetIsDisposable(state));
    }
    // Metadata state alone is never enough: source re-authentication and the
    // explicit invalidation result remain mandatory independent gates.
    RL_CHECK(role1RescueInvalidateOutcomeAcceptedForTesting(
        0, 0, -1, true, true));
    RL_CHECK(!role1RescueInvalidateOutcomeAcceptedForTesting(
        0, 0, -1, false, true));
    RL_CHECK(!role1RescueInvalidateOutcomeAcceptedForTesting(
        0, 0, -1, true, false));
    RL_CHECK(!role1RescueInvalidateOutcomeAcceptedForTesting(
        -2, 0, -1, true, true));
    return true;
}

} // namespace

bool testRole1MigrationRuntimeFacade() {
    RuntimeFixture fixture;
    RL_CHECK(makeRuntimeFixture(fixture));
    return testDisposablePreWriteTargetPolicy() &&
        testHappyPathAndExactOffsets(fixture) &&
        testAuthSequenceAndFreshSessionRules(fixture) &&
        testBoundsTimeoutAndAbortOnce(fixture) &&
        testManifestBoundaryAndPowerLossRecovery(fixture);
}
