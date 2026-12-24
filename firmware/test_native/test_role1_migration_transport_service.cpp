#include "test_support.h"

#include <stdio.h>
#include <string.h>

#include <string>
#include <type_traits>
#include <vector>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/platform_role1_migration_transport.h"
#include "rangelink_production/role1_migration_transport_service.h"

using namespace rangelink::core;
using namespace rangelink::production;

namespace {

const uint8_t kTestTlsLeafSha256[32] = {0xA5U};

Role1MigrationTransportJournalWorkingSet &journalWorkingSet() {
    static Role1MigrationTransportJournalWorkingSet working;
    return working;
}

static_assert(kRole1MigrationTransportRequiredTransmitReservation == 30U,
              "Role-1 migration must reserve one closed 30-sequence range");
static_assert(!std::is_copy_constructible<
                  ProductionRole1MigrationTransportService>::value,
              "the migration transport service must have one owner");

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 11U);
    }
}

RequestId requestId(uint8_t seed) {
    RequestId value = {};
    fillBytes(value.bytes, sizeof(value.bytes), seed);
    return value;
}

Role1MigrationAuthenticatedSessionBinding sessionBinding(
    uint8_t seed,
    uint64_t session_serial
) {
    Role1MigrationAuthenticatedSessionBinding value = {};
    fillBytes(value.board_id.bytes, sizeof(value.board_id.bytes), seed);
    fillBytes(value.pairing_credential_id.bytes,
              sizeof(value.pairing_credential_id.bytes),
              static_cast<uint8_t>(seed + 0x20U));
    fillBytes(value.session_nonce.bytes,
              sizeof(value.session_nonce.bytes),
              static_cast<uint8_t>(seed + 0x40U));
    value.credential_key_id = 9;
    value.credential_epoch = 17;
    value.session_serial = session_serial;
    return value;
}

bool signManifest(OtaManifestV2 &manifest, const uint8_t private_key[32]) {
    static const uint8_t domain[] =
        "RangeLink-v2/ota-manifest-v2-signature";
    uint8_t tbs[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, tbs) != OtaStatus::Ok) {
        return false;
    }
    const ByteSpan spans[] = {
        {domain, sizeof(domain) - 1U}, {tbs, sizeof(tbs)}};
    const bool signed_ok = CryptoProvider::p256SignRawLowS(
        private_key, spans, 2, manifest.signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(tbs, sizeof(tbs));
    return signed_ok;
}

struct ServiceFixture {
    Role1MigrationAuthenticatedSessionBinding initial_binding = {};
    RequestId campaign_operation = {};
    RequestId initial_message = {};
    OtaV2VerificationContext verification_context = {};
    uint8_t encoded_manifest[kOtaManifestV2Bytes] = {};
};

bool makeFixture(ServiceFixture &fixture) {
    fixture = ServiceFixture{};
    fixture.initial_binding = sessionBinding(0x11U, 20);
    fixture.campaign_operation = requestId(0x71U);
    fixture.initial_message = requestId(0x51U);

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
    manifest.image_size = 512;
    manifest.verified_image_length = manifest.image_size;
    fillBytes(manifest.image_digest, sizeof(manifest.image_digest), 0xA1U);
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
    if (CryptoProvider::generateP256KeyPair(private_key, public_key) !=
            CryptoStatus::Ok ||
        !signManifest(manifest, private_key)) {
        CryptoProvider::secureZero(private_key, sizeof(private_key));
        CryptoProvider::secureZero(public_key, sizeof(public_key));
        return false;
    }
    CryptoProvider::secureZero(private_key, sizeof(private_key));

    OtaV2VerificationContext &context = fixture.verification_context;
    context.base.board_id = fixture.initial_binding.board_id;
    memcpy(context.base.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(context.base.product_id.bytes));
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

    const bool encoded = encodeOtaManifestV2(
        manifest, fixture.encoded_manifest) == OtaStatus::Ok;
    CryptoProvider::secureZero(&manifest, sizeof(manifest));
    return encoded;
}

bool encodeFixed(
    const uint8_t *bytes,
    size_t length,
    char *output,
    size_t capacity
) {
    size_t output_length = 0;
    return encodeBase64UrlExact(
        bytes, length, output, capacity, output_length) == LanStatus::Ok &&
        output_length + 1U <= capacity;
}

bool formatUuid(const RequestId &value, char output[37]) {
    return formatLowercaseUuid(value, output) == LanStatus::Ok;
}

size_t buildOpenJson(
    const ServiceFixture &fixture,
    const uint8_t manifest[kOtaManifestV2Bytes],
    uint64_t sequence,
    char *output,
    size_t capacity
) {
    char board[24] = {};
    char credential[24] = {};
    char nonce[24] = {};
    char token[44] = {};
    char manifest_text[257] = {};
    char message[37] = {};
    char campaign[37] = {};
    uint8_t token_bytes[32] = {};
    fillBytes(token_bytes, sizeof(token_bytes), 0xE1U);
    if (!encodeFixed(fixture.initial_binding.board_id.bytes, 16,
                     board, sizeof(board)) ||
        !encodeFixed(
            fixture.initial_binding.pairing_credential_id.bytes, 16,
            credential, sizeof(credential)) ||
        !encodeFixed(fixture.initial_binding.session_nonce.bytes, 16,
                     nonce, sizeof(nonce)) ||
        !encodeFixed(token_bytes, sizeof(token_bytes),
                     token, sizeof(token)) ||
        !encodeFixed(manifest, kOtaManifestV2Bytes,
                     manifest_text, sizeof(manifest_text)) ||
        !formatUuid(fixture.initial_message, message) ||
        !formatUuid(fixture.campaign_operation, campaign)) {
        CryptoProvider::secureZero(token_bytes, sizeof(token_bytes));
        return 0;
    }
    CryptoProvider::secureZero(token_bytes, sizeof(token_bytes));
    const int count = snprintf(
        output, capacity,
        "{\"protocol\":{\"major\":2,\"minor\":0},"
        "\"type\":\"migration.open\",\"messageId\":\"%s\","
        "\"correlationId\":null,\"boardId\":\"%s\","
        "\"pairingCredentialId\":\"%s\",\"keyId\":\"%u\","
        "\"epoch\":\"%llu\",\"sequence\":\"%llu\","
        "\"sessionNonce\":\"%s\",\"sentAtMs\":\"1000\","
        "\"expiresAtMs\":\"31000\",\"payload\":{"
        "\"pairingCredentialId\":\"%s\","
        "\"controllerProof\":\"%s\",\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"13\","
        "\"campaignOperationId\":\"%s\","
        "\"attemptOperationId\":\"%s\","
        "\"signedManifest\":\"%s\"}}",
        message, board, credential, fixture.initial_binding.credential_key_id,
        static_cast<unsigned long long>(
            fixture.initial_binding.credential_epoch),
        static_cast<unsigned long long>(sequence), nonce,
        credential, token, nonce, campaign, message, manifest_text);
    return count <= 0 || static_cast<size_t>(count) >= capacity
        ? 0U : static_cast<size_t>(count);
}

size_t buildResumeJson(
    const ServiceFixture &fixture,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const RequestId &message_id,
    const RequestId &attempt_id,
    uint64_t sequence,
    char *output,
    size_t capacity
) {
    char board[24] = {};
    char credential[24] = {};
    char nonce[24] = {};
    char token[44] = {};
    char manifest_text[257] = {};
    char message[37] = {};
    char campaign[37] = {};
    char attempt[37] = {};
    uint8_t token_bytes[32] = {};
    fillBytes(token_bytes, sizeof(token_bytes), 0xE1U);
    if (!encodeFixed(binding.board_id.bytes, 16, board, sizeof(board)) ||
        !encodeFixed(binding.pairing_credential_id.bytes, 16,
                     credential, sizeof(credential)) ||
        !encodeFixed(binding.session_nonce.bytes, 16,
                     nonce, sizeof(nonce)) ||
        !encodeFixed(token_bytes, sizeof(token_bytes),
                     token, sizeof(token)) ||
        !encodeFixed(fixture.encoded_manifest, kOtaManifestV2Bytes,
                     manifest_text, sizeof(manifest_text)) ||
        !formatUuid(message_id, message) ||
        !formatUuid(fixture.campaign_operation, campaign) ||
        !formatUuid(attempt_id, attempt)) {
        CryptoProvider::secureZero(token_bytes, sizeof(token_bytes));
        return 0;
    }
    CryptoProvider::secureZero(token_bytes, sizeof(token_bytes));
    const int count = snprintf(
        output, capacity,
        "{\"protocol\":{\"major\":2,\"minor\":0},"
        "\"type\":\"migration.resume\",\"messageId\":\"%s\","
        "\"correlationId\":null,\"boardId\":\"%s\","
        "\"pairingCredentialId\":\"%s\",\"keyId\":\"%u\","
        "\"epoch\":\"%llu\",\"sequence\":\"%llu\","
        "\"sessionNonce\":\"%s\",\"sentAtMs\":\"1000\","
        "\"expiresAtMs\":\"31000\",\"payload\":{"
        "\"pairingCredentialId\":\"%s\","
        "\"controllerProof\":\"%s\",\"challengeNonce\":\"%s\","
        "\"supportedProtocol\":{\"major\":2,\"minor\":0},"
        "\"credentialGeneration\":\"13\","
        "\"campaignOperationId\":\"%s\","
        "\"attemptOperationId\":\"%s\","
        "\"signedManifest\":\"%s\"}}",
        message, board, credential, binding.credential_key_id,
        static_cast<unsigned long long>(binding.credential_epoch),
        static_cast<unsigned long long>(sequence), nonce,
        credential, token, nonce, campaign, attempt, manifest_text);
    return count <= 0 || static_cast<size_t>(count) >= capacity
        ? 0U : static_cast<size_t>(count);
}

class MemoryJournalStore final
    : public Role1MigrationTransportJournalBlobStore {
public:
    MemoryJournalStore()
        : images{}, lengths{}, reads(0), writes(0), fail_next_write(false),
          store_then_fail_next_write(false),
          fail_read_after_next_write(false), fail_next_read(false) {}

    bool readRole1MigrationTransportSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        ++reads;
        length = 0;
        if (fail_next_read) {
            fail_next_read = false;
            return false;
        }
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        if (lengths[slot] != 0) {
            memcpy(output, images[slot], lengths[slot]);
            length = lengths[slot];
        }
        return true;
    }

    bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++writes;
        if (slot > 1U || input == nullptr ||
            length != kRole1MigrationTransportJournalEncodedBytes) {
            return false;
        }
        if (fail_next_write) {
            fail_next_write = false;
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        if (fail_read_after_next_write) {
            fail_read_after_next_write = false;
            fail_next_read = true;
        }
        if (store_then_fail_next_write) {
            store_then_fail_next_write = false;
            return false;
        }
        return true;
    }

    uint8_t images[2][kRole1MigrationTransportJournalEncodedBytes];
    size_t lengths[2];
    size_t reads;
    size_t writes;
    bool fail_next_write;
    bool store_then_fail_next_write;
    bool fail_read_after_next_write;
    bool fail_next_read;
};

enum class FakeRuntimeOpenMode : uint8_t {
    Streaming = 1,
    FullReadback,
    PreviouslyCompleted,
};

class FakeRuntime final : public Role1MigrationTransportRuntimePort {
public:
    explicit FakeRuntime(FakeRuntimeOpenMode selected)
        : mode(selected), current_state(Role1MigrationRuntimeState::Idle),
          active_binding{}, active_operation{}, terminal{},
          open_calls(0), receive_calls(0), disconnect_calls(0),
          last_receive{}, complete_on_receive(false),
          fail_receive_with_restart(false), restart_required(false),
          fail_open(false), attempt_bind_counter(nullptr),
          open_seen_after_attempt_bind(false), strict_observer(nullptr),
          observer_store(nullptr), observation_calls(0),
          observer_status(Role1MigrationTransportStatus::InvalidArgument),
          observed_record{}, observed_decision{} {}
    Role1MigrationRuntimeStatus openAuthenticated(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &operation_id,
        const uint8_t *,
        size_t encoded_length,
        uint64_t
    ) override {
        ++open_calls;
        open_seen_after_attempt_bind = attempt_bind_counter == nullptr ||
            *attempt_bind_counter != 0U;
        if (strict_observer != nullptr) {
            ++observation_calls;
            observer_status = observer_store == nullptr
                ? Role1MigrationTransportStatus::InvalidArgument
                : strict_observer->observe(
                      *observer_store, observed_record,
                      observed_decision);
            if (observer_status != Role1MigrationTransportStatus::Ok ||
                observed_record.last_mutation !=
                    Role1MigrationTransportMutation::FreshAttempt ||
                !fixedBytesEqual(
                    observed_record.attempt_operation_id, operation_id) ||
                observed_record.session_serial != binding.session_serial) {
                current_state = Role1MigrationRuntimeState::Faulted;
                restart_required = true;
                return Role1MigrationRuntimeStatus::InstallerFailure;
            }
        }
        if (fail_open) {
            current_state = Role1MigrationRuntimeState::Faulted;
            return Role1MigrationRuntimeStatus::ManifestRejected;
        }
        if (encoded_length != kOtaManifestV2Bytes) {
            return Role1MigrationRuntimeStatus::InvalidArgument;
        }
        active_binding = binding;
        active_operation = operation_id;
        if (mode == FakeRuntimeOpenMode::Streaming) {
            current_state = Role1MigrationRuntimeState::Streaming;
            return Role1MigrationRuntimeStatus::Ok;
        }
        current_state = Role1MigrationRuntimeState::Terminal;
        terminal.status = Role1MigrationRuntimeStatus::Completed;
        terminal.operation_id = operation_id;
        terminal.expected_image_bytes = 512;
        terminal.received_image_bytes = 0;
        terminal.completion_provenance =
            mode == FakeRuntimeOpenMode::FullReadback
            ? Role1MigrationCompletionProvenance::FullReadbackRecovery
            : Role1MigrationCompletionProvenance::PreviouslyCompleted;
        terminal.recovered_from_full_readback =
            role1MigrationRecoveredFromFullReadback(
                terminal.completion_provenance);
        return Role1MigrationRuntimeStatus::Completed;
    }
    Role1MigrationRuntimeStatus receiveAuthenticatedBytes(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const uint8_t *bytes,
        size_t length,
        uint64_t,
        size_t &consumed
    ) override {
        ++receive_calls;
        consumed = 0;
        if (current_state != Role1MigrationRuntimeState::Streaming ||
            memcmp(&binding, &active_binding, sizeof(binding)) != 0 ||
            bytes == nullptr || length == 0) {
            return Role1MigrationRuntimeStatus::WrongSession;
        }
        last_receive.assign(bytes, bytes + length);
        if (fail_receive_with_restart) {
            consumed = length > 1U ? length - 1U : length;
            current_state = Role1MigrationRuntimeState::Faulted;
            restart_required = true;
            return Role1MigrationRuntimeStatus::InstallerFailure;
        }
        consumed = length;
        if (!complete_on_receive) return Role1MigrationRuntimeStatus::Ok;
        terminal.status = Role1MigrationRuntimeStatus::Completed;
        terminal.operation_id = active_operation;
        terminal.expected_image_bytes = 512;
        terminal.received_image_bytes = 512;
        terminal.completion_provenance =
            Role1MigrationCompletionProvenance::Streamed;
        terminal.recovered_from_full_readback = false;
        current_state = Role1MigrationRuntimeState::Terminal;
        return Role1MigrationRuntimeStatus::Completed;
    }
    Role1MigrationRuntimeStatus disconnectAuthenticated(
        const Role1MigrationAuthenticatedSessionBinding &,
        uint64_t
    ) override {
        ++disconnect_calls;
        current_state = Role1MigrationRuntimeState::Aborted;
        return Role1MigrationRuntimeStatus::Disconnected;
    }
    Role1MigrationRuntimeStatus tick(uint64_t) override {
        if (current_state == Role1MigrationRuntimeState::Streaming) {
            return Role1MigrationRuntimeStatus::Ok;
        }
        if (current_state == Role1MigrationRuntimeState::Terminal) {
            return Role1MigrationRuntimeStatus::Completed;
        }
        return Role1MigrationRuntimeStatus::Disconnected;
    }
    Role1MigrationRuntimeState state() const override {
        return current_state;
    }
    bool recoveryRestartRequired() const override {
        return restart_required;
    }
    bool terminalResult(Role1MigrationTerminalResult &output) const override {
        if (current_state != Role1MigrationRuntimeState::Terminal) {
            return false;
        }
        output = terminal;
        return true;
    }

    FakeRuntimeOpenMode mode;
    Role1MigrationRuntimeState current_state;
    Role1MigrationAuthenticatedSessionBinding active_binding;
    RequestId active_operation;
    Role1MigrationTerminalResult terminal;
    size_t open_calls;
    size_t receive_calls;
    size_t disconnect_calls;
    std::vector<uint8_t> last_receive;
    bool complete_on_receive;
    bool fail_receive_with_restart;
    bool restart_required;
    bool fail_open;
    const size_t *attempt_bind_counter;
    bool open_seen_after_attempt_bind;
    Role1MigrationTransportJournalStrictObserver *strict_observer;
    MemoryJournalStore *observer_store;
    size_t observation_calls;
    Role1MigrationTransportStatus observer_status;
    Role1MigrationTransportRecord observed_record;
    Role1MigrationTransportBootDecision observed_decision;
};

class FakePlatform final : public Role1MigrationTransportServicePlatformOps {
public:
    explicit FakePlatform(const ServiceFixture &source)
        : fixture(source), resume_binding{}, observe_calls(0),
          reserve_calls(0), recover_calls(0), resume_calls(0),
          revalidate_calls(0), attempt_bind_calls(0), reject_bind_calls(0),
          outbound_calls(0), snapshot_calls(0),
          v4_receive_floor(301), rx_before_reserve(0),
          rx_after_reserve(0), writes_seen_before_reserve(0),
          journal_write_counter(nullptr), oversized_reservation(false),
          revalidate_ok(true), bind_attempt_ok(true),
          reject_requires_restart(false),
          tear_peer_after_attempt_bind_store(nullptr),
          bound_attempt{}, reentry_service(nullptr), reentry_json(nullptr),
          reentry_json_length(0), reentry_binding{}, trigger_reentry(false),
          reentry_status(Role1MigrationTransportServiceStatus::Ok),
          outbound_seed(0x90U) {}

    bool observeInitialOpenReadOnly(
        const LanEnvelope &,
        const LanMigrationOpenRequest &,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        Role1MaintenanceIngressPlane,
        Role1MigrationInitialOpenObservation &output
    ) override {
        ++observe_calls;
        if (trigger_reentry && reentry_service != nullptr) {
            trigger_reentry = false;
            reentry_status =
                reentry_service->acceptAuthenticatedInitialOpen(
                    reentry_json, reentry_json_length, reentry_binding,
                    2, 2000);
        }
        output.binding = binding;
        output.verification_context = fixture.verification_context;
        output.board_epoch = 41;
        output.pairing_credential_generation = 13;
        output.board_revision = 7;
        output.v4_generation = 19;
        fillBytes(output.v4_digest, sizeof(output.v4_digest), 0x31U);
        output.expected_frozen_v4_generation = 20;
        fillBytes(output.expected_frozen_v4_digest,
                  sizeof(output.expected_frozen_v4_digest), 0x51U);
        output.receive_floor = v4_receive_floor;
        output.next_transmit_sequence = 501;
        output.reserved_transmit_end = 501 +
            kRole1MigrationTransportRequiredTransmitReservation;
        return true;
    }

    bool reserveInitialOpen(
        const LanEnvelope &envelope,
        const LanMigrationOpenRequest &request,
        const uint8_t signed_manifest_digest[32],
        const Role1MigrationInitialOpenObservation &observation,
        uint64_t required_transmit_sequences,
        Role1MaintenanceIngressPlane ingress_plane,
        Role1MigrationTransportPreparation &output
    ) override {
        ++reserve_calls;
        writes_seen_before_reserve = journal_write_counter == nullptr
            ? 0 : *journal_write_counter;
        rx_before_reserve = v4_receive_floor;
        // migration.open is deliberately not consumed in v4.
        rx_after_reserve = v4_receive_floor;
        if (required_transmit_sequences !=
                kRole1MigrationTransportRequiredTransmitReservation ||
            (ingress_plane ==
                 Role1MaintenanceIngressPlane::LegacyApplicationSession &&
             envelope.sequence != v4_receive_floor) ||
            observation.receive_floor != v4_receive_floor) {
            return false;
        }
        output.campaign.board_id = fixture.initial_binding.board_id;
        output.campaign.board_epoch = observation.board_epoch;
        output.campaign.pairing_credential_id =
            fixture.initial_binding.pairing_credential_id;
        output.campaign.credential_key_id =
            fixture.initial_binding.credential_key_id;
        output.campaign.credential_generation =
            observation.pairing_credential_generation;
        output.campaign.credential_epoch =
            fixture.initial_binding.credential_epoch;
        output.campaign.frozen_v4_generation =
            observation.expected_frozen_v4_generation;
        memcpy(output.campaign.frozen_v4_digest,
               observation.expected_frozen_v4_digest,
               sizeof(output.campaign.frozen_v4_digest));
        memcpy(output.campaign.signed_manifest_digest,
               signed_manifest_digest, 32);
        output.campaign.root_campaign_operation_id =
            request.campaign_operation_id;
        output.ingress_plane = ingress_plane;
        output.initial_attempt_operation_id = envelope.message_id;
        output.initial_session_serial =
            fixture.initial_binding.session_serial;
        output.frozen_v4_receive_floor = observation.receive_floor;
        output.migration_open_sequence = envelope.sequence;
        output.reserved_transmit_begin = observation.next_transmit_sequence;
        output.reserved_transmit_end = output.reserved_transmit_begin +
            required_transmit_sequences +
            (oversized_reservation ? 1U : 0U);
        return true;
    }

    bool authenticateStickyResume(
        const LanEnvelope &,
        const LanMigrationResumeRequest &,
        const uint8_t *,
        size_t,
        const uint8_t[32],
        const Role1MigrationTransportCampaignBinding &,
        Role1MaintenanceIngressPlane,
        uint64_t,
        uint64_t,
        Role1MigrationStickyResumeObservation &output
    ) override {
        ++resume_calls;
        output.binding = resume_binding;
        output.board_revision = 7;
        output.pairing_credential_generation = 13;
        return true;
    }

    bool bindFreshAuthenticatedAttempt(
        const Role1MigrationTransportRecord &record,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const RequestId &attempt_operation_id,
        uint64_t authenticated_hello_sequence
    ) override {
        ++attempt_bind_calls;
        bound_attempt = record;
        const bool exact = bind_attempt_ok &&
            memcmp(&binding, &resume_binding, sizeof(binding)) == 0 &&
            fixedBytesEqual(
                attempt_operation_id, record.attempt_operation_id) &&
            record.session_serial == binding.session_serial &&
            authenticated_hello_sequence + 1U == record.rx_cursor &&
            record.last_mutation ==
                Role1MigrationTransportMutation::FreshAttempt;
        if (exact && tear_peer_after_attempt_bind_store != nullptr) {
            const uint8_t selected = static_cast<uint8_t>(
                (record.journal_generation - 1U) & 1U);
            tear_peer_after_attempt_bind_store->lengths[selected ^ 1U] =
                17U;
        }
        return exact;
    }

    bool rejectFreshAuthenticatedAttempt() override {
        ++reject_bind_calls;
        const bool result = reject_requires_restart;
        reject_requires_restart = false;
        return result;
    }

    bool recoverPreFreezeIntent(
        const Role1MigrationTransportPreFreezeIntent &intent,
        Role1MigrationTransportPreparation &output
    ) override {
        ++recover_calls;
        output.campaign = intent.expected_frozen_campaign;
        output.ingress_plane = intent.ingress_plane;
        output.initial_attempt_operation_id =
            intent.initial_attempt_operation_id;
        output.initial_session_serial = intent.initial_session_serial;
        output.frozen_v4_receive_floor = intent.frozen_v4_receive_floor;
        output.migration_open_sequence = intent.migration_open_sequence;
        output.reserved_transmit_begin = intent.reserved_transmit_begin;
        output.reserved_transmit_end = intent.reserved_transmit_end;
        return true;
    }

    bool revalidateFrozenSession(
        const Role1MigrationAuthenticatedSessionBinding &,
        const RequestId &
    ) override {
        ++revalidate_calls;
        return revalidate_ok;
    }

    bool makeFrozenOutboundEnvelope(
        LanMessageType type,
        const RequestId &correlation_id,
        uint64_t sequence,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        LanOutboundEnvelope &output
    ) override {
        ++outbound_calls;
        output.type = type;
        output.message_id = requestId(outbound_seed++);
        output.has_correlation_id = true;
        output.correlation_id = correlation_id;
        output.board_id = binding.board_id;
        output.pairing_credential_id = binding.pairing_credential_id;
        output.key_id = binding.credential_key_id;
        output.epoch = binding.credential_epoch;
        output.sequence = sequence;
        output.session_nonce = binding.session_nonce;
        output.sent_at_ms = 2000;
        output.expires_at_ms = 32000;
        return true;
    }

    LanStatus serializeFreshMandatorySnapshot(
        const LanOutboundEnvelope &envelope,
        uint64_t expected_board_revision,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        ++snapshot_calls;
        PersistentState snapshot = {};
        initializeEmptyState(snapshot, envelope.epoch);
        snapshot.board_revision = expected_board_revision;
        snapshot.provisioning.board_id = envelope.board_id;
        return serializeSnapshot(
            envelope, snapshot, output, capacity, length);
    }

    ServiceFixture fixture;
    Role1MigrationAuthenticatedSessionBinding resume_binding;
    size_t observe_calls;
    size_t reserve_calls;
    size_t recover_calls;
    size_t resume_calls;
    size_t revalidate_calls;
    size_t attempt_bind_calls;
    size_t reject_bind_calls;
    size_t outbound_calls;
    size_t snapshot_calls;
    uint64_t v4_receive_floor;
    uint64_t rx_before_reserve;
    uint64_t rx_after_reserve;
    size_t writes_seen_before_reserve;
    const size_t *journal_write_counter;
    bool oversized_reservation;
    bool revalidate_ok;
    bool bind_attempt_ok;
    bool reject_requires_restart;
    MemoryJournalStore *tear_peer_after_attempt_bind_store;
    Role1MigrationTransportRecord bound_attempt;
    ProductionRole1MigrationTransportService *reentry_service;
    const uint8_t *reentry_json;
    size_t reentry_json_length;
    Role1MigrationAuthenticatedSessionBinding reentry_binding;
    bool trigger_reentry;
    Role1MigrationTransportServiceStatus reentry_status;
    uint8_t outbound_seed;
};

class CapturingExactIo final : public Role1MigrationTlsExactWriteIo {
public:
    explicit CapturingExactIo(bool short_result = false)
        : short_write(short_result), calls(0), frames() {}
    Role1MigrationTlsWriteResult writeRole1MigrationWireBytes(
        const uint8_t *wire_bytes,
        size_t wire_length
    ) override {
        ++calls;
        if (wire_bytes == nullptr || wire_length < 5U) {
            return {Role1MigrationTlsWriteDisposition::Failure, -1};
        }
        const uint32_t json_length = readBe32(wire_bytes);
        if (json_length != wire_length - 4U) {
            return {Role1MigrationTlsWriteDisposition::Failure, -1};
        }
        frames.emplace_back(
            reinterpret_cast<const char *>(wire_bytes + 4), json_length);
        if (short_write) {
            return {Role1MigrationTlsWriteDisposition::Progress,
                    static_cast<int64_t>(wire_length - 1U)};
        }
        return {Role1MigrationTlsWriteDisposition::Progress,
                static_cast<int64_t>(wire_length)};
    }

    bool short_write;
    size_t calls;
    std::vector<std::string> frames;
};

class ScriptCloseIo final : public Role1MigrationTlsReciprocalCloseIo {
public:
    ScriptCloseIo() : calls(0), complete(false) {}
    Role1MigrationTlsCloseDisposition
    continueRole1MigrationReciprocalClose() override {
        ++calls;
        return complete ? Role1MigrationTlsCloseDisposition::Complete
                        : Role1MigrationTlsCloseDisposition::WantRead;
    }
    size_t calls;
    bool complete;
};

enum class IntegrationWriteMode : uint8_t {
    Full = 1,
    PositiveShort,
    WantRead,
    WantWrite,
};

class IntegrationWriteIo final : public Role1MigrationTlsExactWriteIo {
public:
    explicit IntegrationWriteIo(IntegrationWriteMode selected)
        : mode(selected), calls(0) {}

    Role1MigrationTlsWriteResult writeRole1MigrationWireBytes(
        const uint8_t *wire_bytes,
        size_t wire_length
    ) override {
        ++calls;
        if (wire_bytes == nullptr || wire_length < 5U ||
            readBe32(wire_bytes) != wire_length - 4U) {
            return {Role1MigrationTlsWriteDisposition::Failure, -1};
        }
        switch (mode) {
            case IntegrationWriteMode::Full:
                return {Role1MigrationTlsWriteDisposition::Progress,
                        static_cast<int64_t>(wire_length)};
            case IntegrationWriteMode::PositiveShort:
                return {Role1MigrationTlsWriteDisposition::Progress,
                        static_cast<int64_t>(wire_length - 1U)};
            case IntegrationWriteMode::WantRead:
                return {Role1MigrationTlsWriteDisposition::WantRead, 0};
            case IntegrationWriteMode::WantWrite:
                return {Role1MigrationTlsWriteDisposition::WantWrite, 0};
        }
        return {Role1MigrationTlsWriteDisposition::Failure, -1};
    }

    IntegrationWriteMode mode;
    size_t calls;
};

class IntegrationCloseIo final
    : public Role1MigrationTlsReciprocalCloseIo {
public:
    explicit IntegrationCloseIo(Role1MigrationTlsCloseDisposition selected)
        : disposition(selected), calls(0) {}

    Role1MigrationTlsCloseDisposition
    continueRole1MigrationReciprocalClose() override {
        ++calls;
        return disposition;
    }

    Role1MigrationTlsCloseDisposition disposition;
    size_t calls;
};

bool exactWriteOnce(
    ProductionRole1MigrationTransportService &service,
    LanMessageType expected_type,
    std::string *captured = nullptr
) {
    Role1MigrationExactWritePump pump;
    RL_CHECK_EQ(service.beginRequiredExactWrite(pump),
                Role1MigrationTransportServiceStatus::Ok);
    CapturingExactIo io;
    const Role1MigrationTransportServiceStatus status =
        service.pumpRequiredExactWrite(io);
    RL_CHECK_EQ(io.calls, 1U);
    RL_CHECK_EQ(io.frames.size(), 1U);
    LanEnvelope parsed = {};
    RL_CHECK_EQ(parseLanEnvelope(
                    reinterpret_cast<const uint8_t *>(io.frames[0].data()),
                    io.frames[0].size(), parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.type, expected_type);
    RL_CHECK(status == Role1MigrationTransportServiceStatus::NeedExactWrite ||
             status ==
                 Role1MigrationTransportServiceStatus::NeedRawArtifactBytes);
    if (captured != nullptr) *captured = io.frames[0];
    return true;
}

bool testInvalidManifestLeavesJournalAndV4RxUntouched(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::Streaming);
    FakePlatform platform(fixture);
    platform.journal_write_counter = &store.writes;
    Role1MigrationTransportWireWorkspace wire_workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    RL_CHECK(service.bindWireWorkspace(wire_workspace));
    RL_CHECK_EQ(service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);

    uint8_t invalid[kOtaManifestV2Bytes] = {};
    memcpy(invalid, fixture.encoded_manifest, sizeof(invalid));
    invalid[sizeof(invalid) - 1U] ^= 0x01U;
    char json[4096] = {};
    const size_t length = buildOpenJson(
        fixture, invalid, platform.v4_receive_floor,
        json, sizeof(json));
    RL_CHECK(length != 0);
    RL_CHECK_EQ(service.preflightAuthenticatedInitialOpen(
                    reinterpret_cast<const uint8_t *>(json), length,
                    fixture.initial_binding, 1, 2000,
                    Role1MaintenanceIngressPlane::
                        DirectMaintenanceSession),
                Role1MigrationTransportServiceStatus::ManifestRejected);
    RL_CHECK_EQ(store.writes, 0U);
    RL_CHECK_EQ(platform.reserve_calls, 0U);
    RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                    reinterpret_cast<const uint8_t *>(json), length,
                    fixture.initial_binding, 1, 2000),
                Role1MigrationTransportServiceStatus::ManifestRejected);
    RL_CHECK_EQ(platform.observe_calls, 2U);
    RL_CHECK_EQ(platform.reserve_calls, 0U);
    RL_CHECK_EQ(store.writes, 0U);
    RL_CHECK_EQ(platform.v4_receive_floor, 301U);
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::InitialOpenAllowed);
    RL_CHECK(service.volatileBuffersZeroizedForTesting());
    return true;
}

bool testDirectMaintenanceSequenceIsIndependentFromFrozenAppFloor(
    const ServiceFixture &fixture
) {
    MemoryJournalStore direct_store;
    {
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::Streaming);
        FakePlatform platform(fixture);
        platform.journal_write_counter = &direct_store.writes;
        Role1MigrationTransportWireWorkspace wire_workspace;
        ProductionRole1MigrationTransportService service(
            journal, direct_store, runtime, platform);
        RL_CHECK(service.bindWireWorkspace(wire_workspace));
        RL_CHECK_EQ(service.initializeFromJournal(),
                    Role1MigrationTransportServiceStatus::Ok);
        RL_CHECK(service.initialOpenJournalAbsent());
        char json[4096] = {};
        constexpr uint64_t kMaintenanceSequence = 7U;
        const size_t length = buildOpenJson(
            fixture, fixture.encoded_manifest, kMaintenanceSequence,
            json, sizeof(json));
        RL_CHECK(length != 0);
        RL_CHECK_EQ(service.preflightAuthenticatedInitialOpen(
                        reinterpret_cast<const uint8_t *>(json), length,
                        fixture.initial_binding, 1, 2000,
                        Role1MaintenanceIngressPlane::
                            DirectMaintenanceSession),
                    Role1MigrationTransportServiceStatus::Ok);
        RL_CHECK_EQ(direct_store.writes, 0U);
        RL_CHECK_EQ(platform.reserve_calls, 0U);
        RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                        reinterpret_cast<const uint8_t *>(json), length,
                        fixture.initial_binding, 1, 2000,
                        Role1MaintenanceIngressPlane::
                            DirectMaintenanceSession),
                    Role1MigrationTransportServiceStatus::NeedExactWrite);
        RL_CHECK_EQ(platform.rx_before_reserve, 301U);
        RL_CHECK_EQ(platform.rx_after_reserve, 301U);
        RL_CHECK_EQ(service.journalRecord().rx_replay_floor, 301U);
        RL_CHECK_EQ(service.journalRecord().ingress_plane,
                    Role1MaintenanceIngressPlane::
                        DirectMaintenanceSession);
        RL_CHECK_EQ(service.journalRecord().rx_cursor,
                    kMaintenanceSequence + 1U);
        RL_CHECK_EQ(service.journalRecord().rx_high_watermark,
                    kMaintenanceSequence + 1U);
        uint8_t artifact_hash[32] = {};
        const ByteSpan artifact = {
            fixture.encoded_manifest, sizeof(fixture.encoded_manifest)};
        RL_CHECK_EQ(CryptoProvider::sha256(
                        &artifact, 1, artifact_hash),
                    CryptoStatus::Ok);
        uint8_t journal_hash[32] = {};
        RL_CHECK(service.initialOpenCommitEvidence(
            fixture.campaign_operation, fixture.initial_message,
            artifact_hash, journal_hash));
        uint8_t zero_hash[32] = {};
        RL_CHECK(memcmp(journal_hash, zero_hash,
                        sizeof(journal_hash)) != 0);
        CryptoProvider::secureZero(artifact_hash, sizeof(artifact_hash));
        CryptoProvider::secureZero(journal_hash, sizeof(journal_hash));
    }
    {
        AtomicRole1MigrationTransportJournal restarted(journalWorkingSet());
        Role1MigrationTransportRecord record = {};
        Role1MigrationTransportBootDecision decision = {};
        RL_CHECK_EQ(restarted.load(
                        direct_store, record, decision),
                    Role1MigrationTransportStatus::Ok);
        RL_CHECK_EQ(record.rx_replay_floor, 301U);
        RL_CHECK_EQ(record.ingress_plane,
                    Role1MaintenanceIngressPlane::
                        DirectMaintenanceSession);
        RL_CHECK_EQ(record.rx_cursor, 8U);
        RL_CHECK_EQ(record.rx_high_watermark, 8U);
    }
    {
        MemoryJournalStore store;
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::Streaming);
        FakePlatform platform(fixture);
        Role1MigrationTransportWireWorkspace wire_workspace;
        ProductionRole1MigrationTransportService service(
            journal, store, runtime, platform);
        RL_CHECK(service.bindWireWorkspace(wire_workspace));
        RL_CHECK_EQ(service.initializeFromJournal(),
                    Role1MigrationTransportServiceStatus::Ok);
        char json[4096] = {};
        const size_t length = buildOpenJson(
            fixture, fixture.encoded_manifest, 7U,
            json, sizeof(json));
        RL_CHECK(length != 0);
        RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                        reinterpret_cast<const uint8_t *>(json), length,
                        fixture.initial_binding, 1, 2000,
                        Role1MaintenanceIngressPlane::
                            LegacyApplicationSession),
                    Role1MigrationTransportServiceStatus::
                        FrozenObservationRejected);
        RL_CHECK_EQ(store.writes, 0U);
        RL_CHECK_EQ(platform.reserve_calls, 0U);
        RL_CHECK_EQ(platform.v4_receive_floor, 301U);
    }
    return true;
}

bool testInitialOpenRejectsOverlappingWireInputAndScrubs(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::Streaming);
    FakePlatform platform(fixture);
    Role1MigrationTransportWireWorkspace wire_workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    RL_CHECK(service.bindWireWorkspace(wire_workspace));
    RL_CHECK_EQ(service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    char json[4096] = {};
    const size_t length = buildOpenJson(
        fixture, fixture.encoded_manifest, platform.v4_receive_floor,
        json, sizeof(json));
    RL_CHECK(length != 0);
    size_t wire_capacity = 0;
    uint8_t *const wire = service.wireBytesForTesting(wire_capacity);
    RL_CHECK(wire != nullptr && wire_capacity >= length);
    memcpy(wire, json, length);
    RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                    wire, length, fixture.initial_binding, 1, 2000),
                Role1MigrationTransportServiceStatus::InvalidArgument);
    RL_CHECK_EQ(store.writes, 0U);
    RL_CHECK_EQ(platform.observe_calls, 0U);
    RL_CHECK(service.volatileBuffersZeroizedForTesting());
    return true;
}

bool testOversizedReservationRejected(const ServiceFixture &fixture) {
    MemoryJournalStore store;
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::Streaming);
    FakePlatform platform(fixture);
    platform.journal_write_counter = &store.writes;
    platform.oversized_reservation = true;
    Role1MigrationTransportWireWorkspace wire_workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    RL_CHECK(service.bindWireWorkspace(wire_workspace));
    RL_CHECK_EQ(service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    char json[4096] = {};
    const size_t length = buildOpenJson(
        fixture, fixture.encoded_manifest, platform.v4_receive_floor,
        json, sizeof(json));
    RL_CHECK(length != 0);
    RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                    reinterpret_cast<const uint8_t *>(json), length,
                    fixture.initial_binding, 1, 2000),
                Role1MigrationTransportServiceStatus::ReservationRejected);
    RL_CHECK_EQ(platform.reserve_calls, 1U);
    // The durable pre-freeze intent must precede the V4 callback. Once the
    // callback returns inconsistent readback the valid intent remains sticky.
    RL_CHECK(platform.writes_seen_before_reserve > 0U);
    RL_CHECK(store.writes > 0U);
    RL_CHECK_EQ(service.journalRecord().stage,
                Role1MigrationTransportStage::PreFreezeIntent);
    RL_CHECK_EQ(platform.rx_before_reserve, platform.rx_after_reserve);
    RL_CHECK(service.recoveryRestartRequired());
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::Faulted);
    RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                    reinterpret_cast<const uint8_t *>(json), length,
                    fixture.initial_binding, 2, 2000),
                Role1MigrationTransportServiceStatus::InvalidState);
    RL_CHECK_EQ(platform.reserve_calls, 1U);
    return true;
}

bool testCompletedBootResumeAndExactClose(const ServiceFixture &fixture) {
    MemoryJournalStore store;
    FakePlatform platform(fixture);
    platform.journal_write_counter = &store.writes;
    {
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
        Role1MigrationTransportWireWorkspace wire_workspace;
        ProductionRole1MigrationTransportService service(
            journal, store, runtime, platform);
        RL_CHECK(service.bindWireWorkspace(wire_workspace));
        RL_CHECK_EQ(service.initializeFromJournal(),
                    Role1MigrationTransportServiceStatus::Ok);
        char json[4096] = {};
        const size_t length = buildOpenJson(
            fixture, fixture.encoded_manifest, platform.v4_receive_floor,
            json, sizeof(json));
        RL_CHECK(length != 0);
        platform.reentry_service = &service;
        platform.reentry_json =
            reinterpret_cast<const uint8_t *>(json);
        platform.reentry_json_length = length;
        platform.reentry_binding = fixture.initial_binding;
        platform.trigger_reentry = true;
        RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                        reinterpret_cast<const uint8_t *>(json), length,
                        fixture.initial_binding, 1, 2000),
                    Role1MigrationTransportServiceStatus::NeedExactWrite);
        RL_CHECK_EQ(platform.reentry_status,
                    Role1MigrationTransportServiceStatus::InvalidState);
        RL_CHECK(!platform.trigger_reentry);
        RL_CHECK(service.volatileBuffersZeroizedForTesting());
        RL_CHECK(!service.transferRequired());
        RL_CHECK_EQ(platform.rx_before_reserve,
                    platform.rx_after_reserve);
        RL_CHECK(platform.writes_seen_before_reserve > 0U);
        RL_CHECK_EQ(service.journalRecord().rx_cursor,
                    platform.v4_receive_floor + 1U);
        std::string ready;
        RL_CHECK(exactWriteOnce(
            service, LanMessageType::MigrationReady, &ready));
        RL_CHECK(ready.find("\"requiredOffset\":\"0\"") !=
                 std::string::npos);
        RL_CHECK(ready.find("\"transferRequired\":false") !=
                 std::string::npos);
        RL_CHECK_EQ(service.state(),
                    Role1MigrationTransportServiceState::
                        TerminalResultWriteRequired);
        RL_CHECK_EQ(service.journalRecord().stage,
                    Role1MigrationTransportStage::Completed);
    }

    AtomicRole1MigrationTransportJournal recovered_journal(journalWorkingSet());
    Role1MigrationTransportJournalStrictObserver strict_observer(
        journalWorkingSet());
    FakeRuntime recovered_runtime(
        FakeRuntimeOpenMode::PreviouslyCompleted);
    recovered_runtime.strict_observer = &strict_observer;
    recovered_runtime.observer_store = &store;
    platform.resume_binding = fixture.initial_binding;
    fillBytes(platform.resume_binding.session_nonce.bytes,
              sizeof(platform.resume_binding.session_nonce.bytes), 0xD1U);
    platform.resume_binding.session_serial = 21;
    Role1MigrationTransportWireWorkspace recovered_wire_workspace;
    ProductionRole1MigrationTransportService recovered(
        recovered_journal, store, recovered_runtime, platform);
    RL_CHECK(recovered.bindWireWorkspace(recovered_wire_workspace));
    RL_CHECK_EQ(recovered.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    RL_CHECK_EQ(recovered.state(),
                Role1MigrationTransportServiceState::StickyResumeRequired);
    const uint64_t resume_sequence = recovered.journalRecord().rx_cursor;
    const RequestId resume_message = requestId(0x61U);
    const RequestId resume_attempt = requestId(0x81U);
    char resume_json[4096] = {};
    const size_t resume_length = buildResumeJson(
        fixture, platform.resume_binding, resume_message,
        resume_attempt, resume_sequence,
        resume_json, sizeof(resume_json));
    RL_CHECK(resume_length != 0);
    recovered_runtime.attempt_bind_counter = &platform.attempt_bind_calls;
    RL_CHECK_EQ(recovered.acceptAuthenticatedStickyResume(
                    reinterpret_cast<const uint8_t *>(resume_json),
                    resume_length, kTestTlsLeafSha256, 2, 2000),
                Role1MigrationTransportServiceStatus::NeedExactWrite);
    RL_CHECK_EQ(platform.attempt_bind_calls, 1U);
    RL_CHECK_EQ(platform.reject_bind_calls, 0U);
    RL_CHECK(recovered_runtime.open_seen_after_attempt_bind);
    RL_CHECK_EQ(recovered_runtime.observation_calls, 1U);
    RL_CHECK_EQ(recovered_runtime.observer_status,
                Role1MigrationTransportStatus::Ok);
    RL_CHECK_EQ(recovered_runtime.observed_record.last_mutation,
                Role1MigrationTransportMutation::FreshAttempt);
    RL_CHECK(fixedBytesEqual(
        recovered_runtime.observed_record.attempt_operation_id,
        resume_attempt));
    RL_CHECK_EQ(platform.bound_attempt.last_mutation,
                Role1MigrationTransportMutation::FreshAttempt);
    RL_CHECK_EQ(platform.bound_attempt.journal_generation,
                recovered.journalRecord().journal_generation);
    RL_CHECK(fixedBytesEqual(
        platform.bound_attempt.attempt_operation_id, resume_attempt));
    RL_CHECK(!recovered.transferRequired());
    RL_CHECK_EQ(recovered.journalRecord().transport_progress,
                Role1MigrationTransportProgress::AwaitingHelloResult);

    RL_CHECK(exactWriteOnce(recovered, LanMessageType::HelloResult));
    RL_CHECK_EQ(recovered.state(),
                Role1MigrationTransportServiceState::
                    MandatorySnapshotWriteRequired);
    RL_CHECK(exactWriteOnce(recovered, LanMessageType::Snapshot));
    RL_CHECK_EQ(platform.snapshot_calls, 1U);
    std::string resumed_ready;
    RL_CHECK(exactWriteOnce(
        recovered, LanMessageType::MigrationReady, &resumed_ready));
    RL_CHECK(resumed_ready.find("\"transferRequired\":false") !=
             std::string::npos);
    RL_CHECK_EQ(recovered.state(),
                Role1MigrationTransportServiceState::
                    TerminalResultWriteRequired);

    Role1MigrationExactWritePump terminal_pump;
    RL_CHECK_EQ(recovered.beginRequiredExactWrite(terminal_pump),
                Role1MigrationTransportServiceStatus::Ok);
    CapturingExactIo terminal_io;
    RL_CHECK_EQ(recovered.pumpRequiredExactWrite(terminal_io),
                Role1MigrationTransportServiceStatus::
                    TerminalReciprocalCloseRequired);
    RL_CHECK_EQ(terminal_io.calls, 1U);
    RL_CHECK_EQ(terminal_io.frames.size(), 1U);
    RL_CHECK(terminal_io.frames[0].find(
                 "\"completionProvenance\":\"previouslyCompleted\"") !=
             std::string::npos);
    RL_CHECK(!recovered.restartPermitted());
    RL_CHECK_EQ(recovered.journalRecord().exact_write_state,
                Role1MigrationExactWriteState::Pending);
    RL_CHECK_EQ(recovered.journalRecord().transport_progress,
                Role1MigrationTransportProgress::ReadyDelivered);

    ScriptCloseIo close_io;
    RL_CHECK_EQ(recovered.pumpTerminalReciprocalClose(close_io),
                Role1MigrationTransportServiceStatus::WantRead);
    RL_CHECK(!recovered.restartPermitted());
    close_io.complete = true;
    RL_CHECK_EQ(recovered.pumpTerminalReciprocalClose(close_io),
                Role1MigrationTransportServiceStatus::KeepFrozen);
    RL_CHECK(recovered.restartPermitted());
    RL_CHECK_EQ(recovered.state(),
                Role1MigrationTransportServiceState::KeepFrozenHandoff);
    RL_CHECK_EQ(recovered.journalRecord().transport_progress,
                Role1MigrationTransportProgress::TerminalDelivered);
    RL_CHECK_EQ(recovered.journalRecord().exact_write_state,
                Role1MigrationExactWriteState::Completed);
    RL_CHECK(recovered.volatileBuffersZeroizedForTesting());
    return true;
}

bool testShortWriteAbandonsWithoutRetry(const ServiceFixture &fixture) {
    MemoryJournalStore store;
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::Streaming);
    FakePlatform platform(fixture);
    platform.journal_write_counter = &store.writes;
    Role1MigrationTransportWireWorkspace wire_workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    RL_CHECK(service.bindWireWorkspace(wire_workspace));
    RL_CHECK_EQ(service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    char json[4096] = {};
    const size_t length = buildOpenJson(
        fixture, fixture.encoded_manifest, platform.v4_receive_floor,
        json, sizeof(json));
    RL_CHECK(length != 0);
    RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                    reinterpret_cast<const uint8_t *>(json), length,
                    fixture.initial_binding, 1, 2000),
                Role1MigrationTransportServiceStatus::NeedExactWrite);
    Role1MigrationExactWritePump pump;
    RL_CHECK_EQ(service.beginRequiredExactWrite(pump),
                Role1MigrationTransportServiceStatus::Ok);
    CapturingExactIo short_io(true);
    RL_CHECK_EQ(service.pumpRequiredExactWrite(short_io),
                Role1MigrationTransportServiceStatus::ExactWriteFailure);
    RL_CHECK_EQ(short_io.calls, 1U);
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::StickyResumeRequired);
    RL_CHECK_EQ(service.journalRecord().attempt_state,
                Role1MigrationTransportAttemptState::Abandoned);
    RL_CHECK_EQ(service.pumpRequiredExactWrite(short_io),
                Role1MigrationTransportServiceStatus::InvalidState);
    RL_CHECK_EQ(short_io.calls, 1U);
    RL_CHECK(service.volatileBuffersZeroizedForTesting());
    return true;
}

bool testRawInputOnlyAfterReady(const ServiceFixture &fixture) {
    MemoryJournalStore store;
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::Streaming);
    runtime.complete_on_receive = true;
    FakePlatform platform(fixture);
    platform.journal_write_counter = &store.writes;
    Role1MigrationTransportWireWorkspace wire_workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    RL_CHECK(service.bindWireWorkspace(wire_workspace));
    RL_CHECK_EQ(service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    char json[4096] = {};
    const size_t length = buildOpenJson(
        fixture, fixture.encoded_manifest, platform.v4_receive_floor,
        json, sizeof(json));
    RL_CHECK(length != 0);
    RL_CHECK_EQ(service.acceptAuthenticatedInitialOpen(
                    reinterpret_cast<const uint8_t *>(json), length,
                    fixture.initial_binding, 1, 2000),
                Role1MigrationTransportServiceStatus::NeedExactWrite);
    const uint8_t raw[] = {'R', '1', 'O', 'T', 1, 2, 3, 4};
    size_t consumed = 99;
    RL_CHECK_EQ(service.receiveRawAuthenticatedBytes(
                    raw, sizeof(raw), 2, consumed),
                Role1MigrationTransportServiceStatus::InvalidState);
    RL_CHECK_EQ(consumed, 0U);
    RL_CHECK_EQ(runtime.receive_calls, 0U);
    RL_CHECK(exactWriteOnce(service, LanMessageType::MigrationReady));
    RL_CHECK(service.transferRequired());
    RL_CHECK_EQ(service.receiveRawAuthenticatedBytes(
                    raw, sizeof(raw), 3, consumed),
                Role1MigrationTransportServiceStatus::NeedExactWrite);
    RL_CHECK_EQ(consumed, sizeof(raw));
    RL_CHECK_EQ(runtime.receive_calls, 1U);
    RL_CHECK_EQ(runtime.last_receive.size(), sizeof(raw));
    RL_CHECK(memcmp(runtime.last_receive.data(), raw, sizeof(raw)) == 0);
    RL_CHECK_EQ(service.journalRecord().stage,
                Role1MigrationTransportStage::Completed);
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::
                    TerminalResultWriteRequired);
    return true;
}

bool testPhase12RuntimeFailureWithPartialConsumptionForcesRestart(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::Streaming);
    runtime.fail_receive_with_restart = true;
    FakePlatform platform(fixture);
    platform.journal_write_counter = &store.writes;
    Role1MigrationTransportWireWorkspace workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    ProductionRole1MigrationLanServicePort service_port(service);
    ProductionRole1MigrationLanTransport transport(service_port);
    RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
    RL_CHECK_EQ(transport.initialize(),
                Role1MigrationLanTransportStatus::NeedFramedInput);
    char json[4096] = {};
    const size_t json_length = buildOpenJson(
        fixture, fixture.encoded_manifest, platform.v4_receive_floor,
        json, sizeof(json));
    RL_CHECK(json_length != 0);
    RL_CHECK_EQ(transport.acceptNormalAuthenticatedOpen(
                    reinterpret_cast<const uint8_t *>(json), json_length,
                    fixture.initial_binding, true, 1, 2000),
                Role1MigrationLanTransportStatus::NeedExactOutput);
    IntegrationWriteIo ready_write(IntegrationWriteMode::Full);
    IntegrationCloseIo unused_close(
        Role1MigrationTlsCloseDisposition::Failure);
    RL_CHECK_EQ(transport.pumpExactOutput(ready_write, unused_close),
                Role1MigrationLanTransportStatus::NeedRawInput);

    const uint8_t raw[] = {'R', '1', 'O', 'T', 1, 2, 3, 4};
    size_t consumed = 0;
    RL_CHECK_EQ(transport.receiveRaw(
                    raw, sizeof(raw), 3, consumed),
                Role1MigrationLanTransportStatus::NeedFrozenShutdown);
    RL_CHECK_EQ(consumed, sizeof(raw) - 1U);
    RL_CHECK(service.recoveryRestartRequired());
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::Faulted);
    RL_CHECK(transport.frozenShutdownRequired());
    RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
    RL_CHECK(transport.restartRequested());
    RL_CHECK_EQ(transport.receiveRaw(raw, sizeof(raw), 4, consumed),
                Role1MigrationLanTransportStatus::InvalidState);
    return true;
}

bool initializeFullReadbackTransport(
    const ServiceFixture &fixture,
    MemoryJournalStore &store,
    FakeRuntime &runtime,
    FakePlatform &platform,
    ProductionRole1MigrationTransportService &service,
    ProductionRole1MigrationLanTransport &transport
) {
    platform.journal_write_counter = &store.writes;
    RL_CHECK_EQ(transport.initialize(),
                Role1MigrationLanTransportStatus::NeedFramedInput);
    char json[4096] = {};
    const size_t length = buildOpenJson(
        fixture, fixture.encoded_manifest, platform.v4_receive_floor,
        json, sizeof(json));
    RL_CHECK(length != 0);
    RL_CHECK_EQ(transport.acceptNormalAuthenticatedOpen(
                    reinterpret_cast<const uint8_t *>(json), length,
                    fixture.initial_binding, true, 1, 2000),
                Role1MigrationLanTransportStatus::NeedExactOutput);
    RL_CHECK_EQ(runtime.current_state, Role1MigrationRuntimeState::Terminal);

    IntegrationWriteIo ready_write(IntegrationWriteMode::Full);
    IntegrationCloseIo unused_close(
        Role1MigrationTlsCloseDisposition::Failure);
    RL_CHECK_EQ(transport.pumpExactOutput(ready_write, unused_close),
                Role1MigrationLanTransportStatus::NeedExactOutput);
    RL_CHECK_EQ(ready_write.calls, 1U);
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::
                    TerminalResultWriteRequired);
    RL_CHECK_EQ(service.journalRecord().stage,
                Role1MigrationTransportStage::Completed);
    return true;
}

bool seedCompletedCampaign(
    const ServiceFixture &fixture,
    MemoryJournalStore &store
) {
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
    FakePlatform platform(fixture);
    Role1MigrationTransportWireWorkspace workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    ProductionRole1MigrationLanServicePort service_port(service);
    ProductionRole1MigrationLanTransport transport(service_port);
    RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
    return initializeFullReadbackTransport(
        fixture, store, runtime, platform, service, transport);
}

bool exerciseRejectedFreshAttempt(
    const ServiceFixture &fixture,
    bool fail_journal_commit
) {
    MemoryJournalStore store;
    RL_CHECK(seedCompletedCampaign(fixture, store));

    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::PreviouslyCompleted);
    FakePlatform platform(fixture);
    platform.resume_binding = fixture.initial_binding;
    fillBytes(platform.resume_binding.session_nonce.bytes,
              sizeof(platform.resume_binding.session_nonce.bytes), 0xD5U);
    platform.resume_binding.session_serial = 31;
    platform.bind_attempt_ok = !fail_journal_commit ? false : true;
    runtime.attempt_bind_counter = &platform.attempt_bind_calls;
    Role1MigrationTransportWireWorkspace workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    RL_CHECK(service.bindWireWorkspace(workspace));
    RL_CHECK_EQ(service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    const uint64_t sequence = service.journalRecord().rx_cursor;
    const RequestId message = requestId(0x68U);
    const RequestId attempt = requestId(0x88U);
    char json[4096] = {};
    const size_t length = buildResumeJson(
        fixture, platform.resume_binding, message, attempt, sequence,
        json, sizeof(json));
    RL_CHECK(length != 0);
    if (fail_journal_commit) store.fail_read_after_next_write = true;

    const Role1MigrationTransportServiceStatus status =
        service.acceptAuthenticatedStickyResume(
            reinterpret_cast<const uint8_t *>(json), length,
            kTestTlsLeafSha256, 7, 2000);
    RL_CHECK_EQ(status, fail_journal_commit
        ? Role1MigrationTransportServiceStatus::JournalFailure
        : Role1MigrationTransportServiceStatus::FrozenObservationRejected);
    RL_CHECK(service.recoveryRestartRequired());
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::Faulted);
    RL_CHECK_EQ(runtime.open_calls, 0U);
    RL_CHECK_EQ(platform.reject_bind_calls, 1U);
    RL_CHECK_EQ(platform.attempt_bind_calls,
                fail_journal_commit ? 0U : 1U);
    RL_CHECK_EQ(service.acceptAuthenticatedStickyResume(
                    reinterpret_cast<const uint8_t *>(json), length,
                    kTestTlsLeafSha256, 8, 2000),
                Role1MigrationTransportServiceStatus::InvalidState);
    RL_CHECK_EQ(runtime.open_calls, 0U);
    return true;
}

bool testFreshAttemptBindingFailureBurnsSessionAndRestarts(
    const ServiceFixture &fixture
) {
    return exerciseRejectedFreshAttempt(fixture, false);
}

bool testFreshAttemptCommitAmbiguityBurnsSessionAndRestarts(
    const ServiceFixture &fixture
) {
    return exerciseRejectedFreshAttempt(fixture, true);
}

bool testRuntimeOpenRejectionBurnsAttemptAndRestarts(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    RL_CHECK(seedCompletedCampaign(fixture, store));
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::PreviouslyCompleted);
    runtime.fail_open = true;
    FakePlatform platform(fixture);
    platform.resume_binding = fixture.initial_binding;
    fillBytes(platform.resume_binding.session_nonce.bytes,
              sizeof(platform.resume_binding.session_nonce.bytes), 0xD9U);
    platform.resume_binding.session_serial = 41;
    platform.reject_requires_restart = true;
    runtime.attempt_bind_counter = &platform.attempt_bind_calls;
    Role1MigrationTransportWireWorkspace workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    RL_CHECK(service.bindWireWorkspace(workspace));
    RL_CHECK_EQ(service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    const uint64_t sequence = service.journalRecord().rx_cursor;
    char json[4096] = {};
    const size_t length = buildResumeJson(
        fixture, platform.resume_binding, requestId(0x6CU),
        requestId(0x8CU), sequence, json, sizeof(json));
    RL_CHECK(length != 0);
    RL_CHECK_EQ(service.acceptAuthenticatedStickyResume(
                    reinterpret_cast<const uint8_t *>(json), length,
                    kTestTlsLeafSha256, 9, 2000),
                Role1MigrationTransportServiceStatus::RuntimeFailure);
    RL_CHECK_EQ(platform.attempt_bind_calls, 1U);
    RL_CHECK_EQ(platform.reject_bind_calls, 1U);
    RL_CHECK_EQ(runtime.open_calls, 1U);
    RL_CHECK(runtime.open_seen_after_attempt_bind);
    RL_CHECK(service.recoveryRestartRequired());
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::Faulted);
    RL_CHECK_EQ(service.acceptAuthenticatedStickyResume(
                    reinterpret_cast<const uint8_t *>(json), length,
                    kTestTlsLeafSha256, 10, 2000),
                Role1MigrationTransportServiceStatus::InvalidState);
    RL_CHECK_EQ(runtime.open_calls, 1U);
    return true;
}

bool testStrictObserverTornPeerBurnsAttemptAndRestarts(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    RL_CHECK(seedCompletedCampaign(fixture, store));
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    Role1MigrationTransportJournalStrictObserver observer(
        journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::PreviouslyCompleted);
    runtime.strict_observer = &observer;
    runtime.observer_store = &store;
    FakePlatform platform(fixture);
    platform.resume_binding = fixture.initial_binding;
    fillBytes(platform.resume_binding.session_nonce.bytes,
              sizeof(platform.resume_binding.session_nonce.bytes), 0xDBU);
    platform.resume_binding.session_serial = 51;
    platform.tear_peer_after_attempt_bind_store = &store;
    runtime.attempt_bind_counter = &platform.attempt_bind_calls;
    Role1MigrationTransportWireWorkspace workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    RL_CHECK(service.bindWireWorkspace(workspace));
    RL_CHECK_EQ(service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    const uint64_t sequence = service.journalRecord().rx_cursor;
    char json[4096] = {};
    const size_t length = buildResumeJson(
        fixture, platform.resume_binding, requestId(0x6DU),
        requestId(0x8DU), sequence, json, sizeof(json));
    RL_CHECK(length != 0);
    const size_t writes_before_attempt = store.writes;
    RL_CHECK_EQ(service.acceptAuthenticatedStickyResume(
                    reinterpret_cast<const uint8_t *>(json), length,
                    kTestTlsLeafSha256, 11, 2000),
                Role1MigrationTransportServiceStatus::RuntimeFailure);
    // Only beginFreshAttempt may mutate the journal.  The strict observation
    // and the failure path add no exact output, snapshot, or image bytes.
    RL_CHECK_EQ(store.writes, writes_before_attempt + 1U);
    RL_CHECK_EQ(platform.attempt_bind_calls, 1U);
    RL_CHECK_EQ(platform.reject_bind_calls, 1U);
    RL_CHECK_EQ(platform.outbound_calls, 0U);
    RL_CHECK_EQ(platform.snapshot_calls, 0U);
    RL_CHECK_EQ(runtime.open_calls, 1U);
    RL_CHECK_EQ(runtime.observation_calls, 1U);
    RL_CHECK_EQ(runtime.observer_status,
                Role1MigrationTransportStatus::ImpossibleHistory);
    RL_CHECK_EQ(runtime.receive_calls, 0U);
    RL_CHECK_EQ(runtime.observed_record.journal_generation, 0U);
    RL_CHECK(fixedBytesAreZero(
        runtime.observed_record.attempt_operation_id));
    RL_CHECK(service.recoveryRestartRequired());
    RL_CHECK_EQ(service.state(),
                Role1MigrationTransportServiceState::Faulted);
    RL_CHECK_EQ(service.acceptAuthenticatedStickyResume(
                    reinterpret_cast<const uint8_t *>(json), length,
                    kTestTlsLeafSha256, 12, 2000),
                Role1MigrationTransportServiceStatus::InvalidState);
    RL_CHECK_EQ(runtime.open_calls, 1U);
    RL_CHECK_EQ(runtime.observation_calls, 1U);
    return true;
}

bool rebootRequiresStickyResume(
    const ServiceFixture &fixture,
    MemoryJournalStore &store
) {
    AtomicRole1MigrationTransportJournal recovered_journal(journalWorkingSet());
    FakeRuntime recovered_runtime(
        FakeRuntimeOpenMode::PreviouslyCompleted);
    FakePlatform recovered_platform(fixture);
    Role1MigrationTransportWireWorkspace recovered_workspace;
    ProductionRole1MigrationTransportService recovered_service(
        recovered_journal, store, recovered_runtime, recovered_platform);
    RL_CHECK(recovered_service.bindWireWorkspace(recovered_workspace));
    RL_CHECK_EQ(recovered_service.initializeFromJournal(),
                Role1MigrationTransportServiceStatus::Ok);
    RL_CHECK_EQ(recovered_service.state(),
                Role1MigrationTransportServiceState::StickyResumeRequired);
    return true;
}

bool testTerminalPendingWriteDisconnectIsBootOnlyRecovery(
    const ServiceFixture &fixture,
    IntegrationWriteMode pending_mode
) {
    MemoryJournalStore store;
    {
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
        FakePlatform platform(fixture);
        Role1MigrationTransportWireWorkspace workspace;
        ProductionRole1MigrationTransportService service(
            journal, store, runtime, platform);
        ProductionRole1MigrationLanServicePort service_port(service);
        ProductionRole1MigrationLanTransport transport(service_port);
        RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
        RL_CHECK(initializeFullReadbackTransport(
            fixture, store, runtime, platform, service,
            transport));

        IntegrationWriteIo pending_write(pending_mode);
        IntegrationCloseIo unused_close(
            Role1MigrationTlsCloseDisposition::Failure);
        const Role1MigrationLanTransportStatus pending =
            transport.pumpExactOutput(pending_write, unused_close);
        RL_CHECK_EQ(pending_write.calls, 1U);
        RL_CHECK(pending == Role1MigrationLanTransportStatus::WantRead ||
                 pending == Role1MigrationLanTransportStatus::WantWrite);

        // Regression: service.disconnect() must consume the live placement
        // pump and persist abandonment before the transport destroys it.
        RL_CHECK_EQ(transport.disconnect(10),
                    Role1MigrationLanTransportStatus::NeedFrozenShutdown);
        RL_CHECK(service.recoveryRestartRequired());
        RL_CHECK(transport.frozenShutdownRequired());
        RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
        RL_CHECK(transport.restartRequested());
        RL_CHECK_EQ(transport.acceptStickyResume(
                        nullptr, 0, kTestTlsLeafSha256, 11, 2000),
                    Role1MigrationLanTransportStatus::InvalidState);
    }
    return rebootRequiresStickyResume(fixture, store);
}

bool testTerminalPositiveShortForcesBootRecovery(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    {
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
        FakePlatform platform(fixture);
        Role1MigrationTransportWireWorkspace workspace;
        ProductionRole1MigrationTransportService service(
            journal, store, runtime, platform);
        ProductionRole1MigrationLanServicePort service_port(service);
        ProductionRole1MigrationLanTransport transport(service_port);
        RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
        RL_CHECK(initializeFullReadbackTransport(
            fixture, store, runtime, platform, service,
            transport));

        IntegrationWriteIo short_write(
            IntegrationWriteMode::PositiveShort);
        IntegrationCloseIo unused_close(
            Role1MigrationTlsCloseDisposition::Failure);
        RL_CHECK_EQ(transport.pumpExactOutput(short_write, unused_close),
                    Role1MigrationLanTransportStatus::NeedFrozenShutdown);
        RL_CHECK_EQ(short_write.calls, 1U);
        RL_CHECK(service.recoveryRestartRequired());
        RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
        RL_CHECK(transport.restartRequested());
    }
    return rebootRequiresStickyResume(fixture, store);
}

bool testTerminalCloseDisconnectIsBootOnlyRecovery(
    const ServiceFixture &fixture,
    Role1MigrationTlsCloseDisposition pending_close
) {
    MemoryJournalStore store;
    {
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
        FakePlatform platform(fixture);
        Role1MigrationTransportWireWorkspace workspace;
        ProductionRole1MigrationTransportService service(
            journal, store, runtime, platform);
        ProductionRole1MigrationLanServicePort service_port(service);
        ProductionRole1MigrationLanTransport transport(service_port);
        RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
        RL_CHECK(initializeFullReadbackTransport(
            fixture, store, runtime, platform, service,
            transport));

        IntegrationWriteIo terminal_write(IntegrationWriteMode::Full);
        IntegrationCloseIo close_io(pending_close);
        RL_CHECK_EQ(transport.pumpExactOutput(terminal_write, close_io),
                    Role1MigrationLanTransportStatus::WantWrite);
        RL_CHECK_EQ(transport.state(),
                    Role1MigrationLanTransportState::
                        TerminalReciprocalClose);
        RL_CHECK_EQ(transport.pumpExactOutput(terminal_write, close_io),
                    pending_close == Role1MigrationTlsCloseDisposition::WantRead
                        ? Role1MigrationLanTransportStatus::WantRead
                        : Role1MigrationLanTransportStatus::WantWrite);
        RL_CHECK_EQ(close_io.calls, 1U);

        RL_CHECK_EQ(transport.disconnect(10),
                    Role1MigrationLanTransportStatus::NeedFrozenShutdown);
        RL_CHECK(service.recoveryRestartRequired());
        RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
        RL_CHECK(transport.restartRequested());
    }
    return rebootRequiresStickyResume(fixture, store);
}

bool testTerminalFullBeforeCloseDisconnectForcesBootRecovery(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    {
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
        FakePlatform platform(fixture);
        Role1MigrationTransportWireWorkspace workspace;
        ProductionRole1MigrationTransportService service(
            journal, store, runtime, platform);
        ProductionRole1MigrationLanServicePort service_port(service);
        ProductionRole1MigrationLanTransport transport(service_port);
        RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
        RL_CHECK(initializeFullReadbackTransport(
            fixture, store, runtime, platform, service,
            transport));

        IntegrationWriteIo terminal_write(IntegrationWriteMode::Full);
        IntegrationCloseIo unused_close(
            Role1MigrationTlsCloseDisposition::Failure);
        RL_CHECK_EQ(transport.pumpExactOutput(terminal_write, unused_close),
                    Role1MigrationLanTransportStatus::WantWrite);
        RL_CHECK_EQ(unused_close.calls, 0U);
        RL_CHECK_EQ(transport.disconnect(10),
                    Role1MigrationLanTransportStatus::NeedFrozenShutdown);
        RL_CHECK(service.recoveryRestartRequired());
        RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
        RL_CHECK(transport.restartRequested());
    }
    return rebootRequiresStickyResume(fixture, store);
}

bool testDestructorPersistsPendingTerminalAbandonment(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    {
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
        FakePlatform platform(fixture);
        Role1MigrationTransportWireWorkspace workspace;
        ProductionRole1MigrationTransportService service(
            journal, store, runtime, platform);
        ProductionRole1MigrationLanServicePort service_port(service);
        {
            ProductionRole1MigrationLanTransport transport(service_port);
            RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
            RL_CHECK(initializeFullReadbackTransport(
                fixture, store, runtime, platform, service,
                transport));
            IntegrationWriteIo pending_write(
                IntegrationWriteMode::WantRead);
            IntegrationCloseIo unused_close(
                Role1MigrationTlsCloseDisposition::Failure);
            RL_CHECK_EQ(transport.pumpExactOutput(
                            pending_write, unused_close),
                        Role1MigrationLanTransportStatus::WantRead);
        }
        // The transport destructor ran while the service and placement pump
        // journal dependencies were live. It must have forced boot-only
        // recovery, not merely invalidated the pump memory.
        RL_CHECK(service.recoveryRestartRequired());
        RL_CHECK_EQ(service.state(),
                    Role1MigrationTransportServiceState::
                        Faulted);
    }
    return rebootRequiresStickyResume(fixture, store);
}

bool testResourceFailurePersistsPendingTerminalAbandonment(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    {
        AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
        FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
        FakePlatform platform(fixture);
        Role1MigrationTransportWireWorkspace workspace;
        ProductionRole1MigrationTransportService service(
            journal, store, runtime, platform);
        ProductionRole1MigrationLanServicePort service_port(service);
        ProductionRole1MigrationLanTransport transport(service_port);
        RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
        RL_CHECK(initializeFullReadbackTransport(
            fixture, store, runtime, platform, service,
            transport));
        IntegrationWriteIo pending_write(
            IntegrationWriteMode::WantWrite);
        IntegrationCloseIo unused_close(
            Role1MigrationTlsCloseDisposition::Failure);
        RL_CHECK_EQ(transport.pumpExactOutput(
                        pending_write, unused_close),
                    Role1MigrationLanTransportStatus::WantWrite);
        transport.reportPlatformResourceFailure();
        RL_CHECK(service.recoveryRestartRequired());
        RL_CHECK(transport.frozenShutdownRequired());
        RL_CHECK(transport.confirmFrozenTransportShutdownAndPiiScrub());
        RL_CHECK(transport.restartRequested());
    }
    return rebootRequiresStickyResume(fixture, store);
}

bool testResourceFailureBeforeCampaignDoesNotMutateJournal(
    const ServiceFixture &fixture
) {
    MemoryJournalStore store;
    AtomicRole1MigrationTransportJournal journal(journalWorkingSet());
    FakeRuntime runtime(FakeRuntimeOpenMode::FullReadback);
    FakePlatform platform(fixture);
    Role1MigrationTransportWireWorkspace workspace;
    ProductionRole1MigrationTransportService service(
        journal, store, runtime, platform);
    ProductionRole1MigrationLanServicePort service_port(service);
    ProductionRole1MigrationLanTransport transport(service_port);
    RL_CHECK(transport.bindBridgeOwnedWorkspace(workspace));
    RL_CHECK_EQ(transport.initialize(),
                Role1MigrationLanTransportStatus::NeedFramedInput);
    transport.reportPlatformResourceFailure();
    RL_CHECK_EQ(store.writes, 0U);
    RL_CHECK(!service.recoveryRestartRequired());
    RL_CHECK_EQ(transport.state(), Role1MigrationLanTransportState::Faulted);
    return true;
}

} // namespace

bool testRole1MigrationTransportService() {
    ServiceFixture fixture;
    RL_CHECK(makeFixture(fixture));
    return testInvalidManifestLeavesJournalAndV4RxUntouched(fixture) &&
        testDirectMaintenanceSequenceIsIndependentFromFrozenAppFloor(
            fixture) &&
        testInitialOpenRejectsOverlappingWireInputAndScrubs(fixture) &&
        testOversizedReservationRejected(fixture) &&
        testCompletedBootResumeAndExactClose(fixture) &&
        testFreshAttemptBindingFailureBurnsSessionAndRestarts(fixture) &&
        testFreshAttemptCommitAmbiguityBurnsSessionAndRestarts(fixture) &&
        testRuntimeOpenRejectionBurnsAttemptAndRestarts(fixture) &&
        testStrictObserverTornPeerBurnsAttemptAndRestarts(fixture) &&
        testShortWriteAbandonsWithoutRetry(fixture) &&
        testRawInputOnlyAfterReady(fixture) &&
        testPhase12RuntimeFailureWithPartialConsumptionForcesRestart(
            fixture) &&
        testTerminalPendingWriteDisconnectIsBootOnlyRecovery(
            fixture, IntegrationWriteMode::WantRead) &&
        testTerminalPendingWriteDisconnectIsBootOnlyRecovery(
            fixture, IntegrationWriteMode::WantWrite) &&
        testTerminalPositiveShortForcesBootRecovery(fixture) &&
        testTerminalFullBeforeCloseDisconnectForcesBootRecovery(fixture) &&
        testTerminalCloseDisconnectIsBootOnlyRecovery(
            fixture, Role1MigrationTlsCloseDisposition::WantRead) &&
        testTerminalCloseDisconnectIsBootOnlyRecovery(
            fixture, Role1MigrationTlsCloseDisposition::WantWrite) &&
        testDestructorPersistsPendingTerminalAbandonment(fixture) &&
        testResourceFailurePersistsPendingTerminalAbandonment(fixture) &&
        testResourceFailureBeforeCampaignDoesNotMutateJournal(fixture);
}
