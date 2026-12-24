#include "rangelink_production/platform_role1_migration_transport.h"

#if !defined(RANGELINK_PRODUCTION) || \
    !defined(RANGELINK_OTA_IMAGE_ROLE) || \
    RANGELINK_OTA_IMAGE_ROLE == 1

#include <errno.h>
#include <limits.h>
#include <new>
#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/pairing.h"
#include "rangelink_production/state_capsule_v5.h"

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <esp_tls_errors.h>
#if !defined(CONFIG_ESP_TLS_USING_MBEDTLS)
#if defined(RANGELINK_PRODUCTION)
#error "Role-1 migration reciprocal TLS close requires pinned mbedTLS esp-tls"
#endif
#else
// Intentional private ABI dependency.  The production toolchain lock and
// build contract pin the ESP-IDF package containing this header/symbol.
extern "C" {
#include "private_include/esp_tls_mbedtls.h"
}
#include <mbedtls/ssl.h>
#endif
#endif

namespace rangelink {
namespace production {
namespace {

constexpr uint64_t kMigrationLanEnvelopeLifetimeMs = 30000;

bool requestIdEqual(
    const core::RequestId &left,
    const core::RequestId &right
) {
    return core::fixedBytesEqual(left, right);
}

bool bindingEqual(
    const Role1MigrationAuthenticatedSessionBinding &left,
    const Role1MigrationAuthenticatedSessionBinding &right
) {
    return core::fixedBytesEqual(left.board_id, right.board_id) &&
        core::fixedBytesEqual(left.pairing_credential_id,
                              right.pairing_credential_id) &&
        left.credential_key_id == right.credential_key_id &&
        left.credential_epoch == right.credential_epoch &&
        left.session_serial == right.session_serial &&
        core::fixedBytesEqual(left.session_nonce, right.session_nonce);
}

bool hashBytes(const uint8_t *bytes, size_t length, uint8_t output[32]) {
    if (bytes == nullptr || length == 0 || output == nullptr) return false;
    const ByteSpan span = {bytes, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr || length == 0) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

bool hashLanResults(
    const PersistentLanResult *results,
    uint8_t output[32]
) {
    return hashBytes(
        reinterpret_cast<const uint8_t *>(results),
        sizeof(PersistentLanResult) * kPersistentLanReplayCacheCapacity,
        output);
}

bool targetPartitionForSlot(
    OtaImageSlot slot,
    OtaPartition &partition
) {
    if (slot == OtaImageSlot::Ota0) {
        partition = OtaPartition::Ota0;
        return true;
    }
    if (slot == OtaImageSlot::Ota1) {
        partition = OtaPartition::Ota1;
        return true;
    }
    return false;
}

bool outboundTypeAllowed(LanMessageType type) {
    return type == LanMessageType::HelloResult ||
        type == LanMessageType::Snapshot ||
        type == LanMessageType::MigrationReady ||
        type == LanMessageType::MigrationResult;
}

} // namespace

ProductionRole1MigrationLanPlatformOps::
ProductionRole1MigrationLanPlatformOps()
    : state_(nullptr), atomic_store_(nullptr), blob_store_(nullptr),
      writer_barrier_(nullptr), entropy_clock_(nullptr),
      inactive_target_slot_(OtaImageSlot::Ota0), binding_{},
      operation_id_{}, frozen_v4_digest_{}, frozen_v4_generation_(0),
      frozen_session_serial_(0),
      begun_(false), reservation_boundary_crossed_(false),
      commit_outcome_ambiguous_(false), frozen_(false) {}

ProductionRole1MigrationLanPlatformOps::
~ProductionRole1MigrationLanPlatformOps() {
    clearSession();
}

bool ProductionRole1MigrationLanPlatformOps::begin(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    OtaImageSlot inactive_target_slot,
    Role1MigrationLanWriterBarrier &writer_barrier,
    Role1MigrationLanEntropyClock &entropy_clock
) {
    OtaPartitionIdentity target = {};
    if (begun_ || !atomic_store.loaded() || atomic_store.quarantined() ||
        !canonicalOtaPartitionIdentity(inactive_target_slot, target) ||
        state.storage_generation == 0 ||
        !state.provisioning.board_identity_provisioned ||
        !state.provisioning.ota_key_provisioned ||
        !state.pairing.pairing_provisioned) {
        return false;
    }
    state_ = &state;
    atomic_store_ = &atomic_store;
    blob_store_ = &blob_store;
    writer_barrier_ = &writer_barrier;
    entropy_clock_ = &entropy_clock;
    inactive_target_slot_ = inactive_target_slot;
    begun_ = true;
    return true;
}

bool ProductionRole1MigrationLanPlatformOps::ready() const {
    return begun_ && state_ != nullptr && atomic_store_ != nullptr &&
        blob_store_ != nullptr && writer_barrier_ != nullptr &&
        entropy_clock_ != nullptr && atomic_store_->loaded() &&
        !atomic_store_->quarantined();
}

bool ProductionRole1MigrationLanPlatformOps::hashCurrentState(
    uint8_t digest[32],
    size_t &encoded_length
) {
    encoded_length = 0;
    if (digest != nullptr) CryptoProvider::secureZero(digest, 32);
    if (!ready() || digest == nullptr) return false;
    AtomicPersistentStore::ScratchLease lease =
        atomic_store_->acquireScratchLease();
    if (!lease.valid() ||
        encodePersistentState(*state_, lease.data(), lease.capacity(),
                              encoded_length) != StateCodecStatus::Ok ||
        encoded_length == 0 ||
        !hashBytes(lease.data(), encoded_length, digest)) {
        encoded_length = 0;
        CryptoProvider::secureZero(digest, 32);
        return false;
    }
    return true;
}

bool ProductionRole1MigrationLanPlatformOps::hashProjectedFrozenState(
    uint64_t reserved_transmit_end,
    uint8_t digest[32],
    size_t &encoded_length
) {
    encoded_length = 0;
    if (!ready() || digest == nullptr || reserved_transmit_end == 0 ||
        state_->storage_generation == UINT64_MAX) {
        if (digest != nullptr) CryptoProvider::secureZero(digest, 32);
        return false;
    }
    const uint64_t old_generation = state_->storage_generation;
    const uint64_t old_transmit = state_->pairing.next_transmit_sequence;
    struct RestoreProjection {
        PersistentState &state;
        uint64_t generation;
        uint64_t transmit;
        ~RestoreProjection() {
            state.storage_generation = generation;
            state.pairing.next_transmit_sequence = transmit;
        }
    } restore{*state_, old_generation, old_transmit};
    state_->storage_generation = old_generation + 1U;
    state_->pairing.next_transmit_sequence = reserved_transmit_end;
    return hashCurrentState(digest, encoded_length);
}

bool ProductionRole1MigrationLanPlatformOps::buildVerificationContext(
    OtaV2VerificationContext &output
) const {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!ready()) return false;
    OtaPartitionIdentity target = {};
    OtaPartition partition = OtaPartition::Ota0;
    if (!canonicalOtaPartitionIdentity(inactive_target_slot_, target) ||
        !targetPartitionForSlot(inactive_target_slot_, partition)) {
        return false;
    }
    output.base.board_id = state_->provisioning.board_id;
    memcpy(output.base.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(output.base.product_id.bytes));
    memcpy(output.base.ota_public_key,
           state_->provisioning.ota_public_key,
           sizeof(output.base.ota_public_key));
    output.base.installed_software_version =
        state_->provisioning.installed_software_version;
    output.base.minimum_secure_version =
        state_->provisioning.minimum_secure_version;
    output.base.inactive_partition = partition;
    output.base.ota_key_provisioned =
        state_->provisioning.ota_key_provisioned;
    output.inactive_partition_address = target.address;
    output.inactive_partition_size = target.size;
    output.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::V5RescueMigrator);
    output.minimum_reader_abi = kRangeLinkOtaReaderAbi;
    output.required_journal_abi = kRangeLinkOtaJournalAbi;
    output.required_authority_abi = kRangeLinkMigrationAuthorityAbi;
    output.allowed_feature_mask = kV5Phase2FeatureMask;
    return true;
}

bool ProductionRole1MigrationLanPlatformOps::
observeInitialOpenReadOnly(
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    Role1MaintenanceIngressPlane ingress_plane,
    Role1MigrationInitialOpenObservation &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    OtaManifestV2 manifest = {};
    OtaPartition target_partition = OtaPartition::Ota0;
    uint8_t digest[32] = {};
    uint8_t frozen_digest[32] = {};
    size_t encoded_length = 0;
    size_t frozen_encoded_length = 0;
    const uint64_t reserved_begin = ready()
        ? state_->pairing.next_transmit_sequence : 0;
    const bool reservation_range_valid = reserved_begin != 0 &&
        reserved_begin <= UINT64_MAX -
            kRole1MigrationTransportRequiredTransmitReservation;
    const uint64_t reserved_end = reservation_range_valid
        ? reserved_begin +
            kRole1MigrationTransportRequiredTransmitReservation : 0;
    const bool known_ingress_plane =
        ingress_plane ==
            Role1MaintenanceIngressPlane::LegacyApplicationSession ||
        ingress_plane ==
            Role1MaintenanceIngressPlane::DirectMaintenanceSession;
    const bool valid = known_ingress_plane && ready() &&
        writer_barrier_->normalAuthenticatedBindingLive(binding) &&
        state_->storage_generation < UINT64_MAX - 1U &&
        binding.session_serial == state_->storage_generation + 1U &&
        state_->pairing.next_receive_sequence != 0 &&
        reservation_range_valid &&
        (ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession ||
         envelope.sequence == state_->pairing.next_receive_sequence) &&
        core::fixedBytesEqual(binding.board_id,
                              state_->provisioning.board_id) &&
        core::fixedBytesEqual(binding.pairing_credential_id,
                              state_->pairing.credential_id) &&
        binding.credential_key_id == state_->pairing.key_id &&
        binding.credential_epoch == state_->pairing.epoch &&
        core::fixedBytesEqual(binding.session_nonce,
                              envelope.session_nonce) &&
        decodeOtaManifestV2(request.signed_manifest,
                            sizeof(request.signed_manifest), manifest) ==
            OtaStatus::Ok &&
        targetPartitionForSlot(inactive_target_slot_, target_partition) &&
        manifest.target_partition == target_partition &&
        hashCurrentState(digest, encoded_length) &&
        encoded_length <= kPersistentImageMaximumBytes &&
        hashProjectedFrozenState(
            reserved_end, frozen_digest, frozen_encoded_length) &&
        frozen_encoded_length == encoded_length &&
        !CryptoProvider::constantTimeEqual(
            digest, frozen_digest, sizeof(digest)) &&
        buildVerificationContext(output.verification_context);
    CryptoProvider::secureZero(&manifest, sizeof(manifest));
    if (!valid) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        CryptoProvider::secureZero(frozen_digest, sizeof(frozen_digest));
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }
    output.binding = binding;
    output.board_epoch = state_->board_epoch;
    output.pairing_credential_generation =
        state_->pairing.credential_generation;
    output.board_revision = state_->board_revision;
    output.v4_generation = state_->storage_generation;
    memcpy(output.v4_digest, digest, sizeof(output.v4_digest));
    output.expected_frozen_v4_generation =
        state_->storage_generation + 1U;
    memcpy(output.expected_frozen_v4_digest, frozen_digest,
           sizeof(output.expected_frozen_v4_digest));
    output.receive_floor = state_->pairing.next_receive_sequence;
    // This is the persisted high-watermark, never the bridge's unused
    // volatile reservation cursor.
    output.next_transmit_sequence = reserved_begin;
    output.reserved_transmit_end = reserved_end;
    CryptoProvider::secureZero(digest, sizeof(digest));
    CryptoProvider::secureZero(frozen_digest, sizeof(frozen_digest));
    return true;
}

bool ProductionRole1MigrationLanPlatformOps::reserveInitialOpen(
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    const uint8_t signed_manifest_digest[32],
    const Role1MigrationInitialOpenObservation &observation,
    uint64_t required_transmit_sequences,
    Role1MaintenanceIngressPlane ingress_plane,
    Role1MigrationTransportPreparation &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    uint8_t current_digest[32] = {};
    uint8_t before_results_digest[32] = {};
    uint8_t after_results_digest[32] = {};
    size_t encoded_length = 0;
    const uint64_t before_receive = ready()
        ? state_->pairing.next_receive_sequence : 0;
    const uint64_t before_generation = ready()
        ? state_->storage_generation : 0;
    const uint64_t reserved_begin = ready()
        ? state_->pairing.next_transmit_sequence : 0;
    const bool known_ingress_plane =
        ingress_plane ==
            Role1MaintenanceIngressPlane::LegacyApplicationSession ||
        ingress_plane ==
            Role1MaintenanceIngressPlane::DirectMaintenanceSession;
    if (!known_ingress_plane || !ready() ||
        signed_manifest_digest == nullptr ||
        reservation_boundary_crossed_ ||
        required_transmit_sequences !=
            kRole1MigrationTransportRequiredTransmitReservation ||
        reserved_begin == 0 ||
        reserved_begin > UINT64_MAX - required_transmit_sequences ||
        before_generation == 0 || before_generation == UINT64_MAX ||
        observation.v4_generation != before_generation ||
        observation.receive_floor != before_receive ||
        (ingress_plane ==
             Role1MaintenanceIngressPlane::LegacyApplicationSession &&
         envelope.sequence != before_receive) ||
        observation.next_transmit_sequence != reserved_begin ||
        observation.reserved_transmit_end !=
            reserved_begin + required_transmit_sequences ||
        observation.expected_frozen_v4_generation !=
            before_generation + 1U ||
        !bytesNonzero(observation.expected_frozen_v4_digest,
                      sizeof(observation.expected_frozen_v4_digest)) ||
        observation.binding.session_serial != before_generation + 1U ||
        !hashCurrentState(current_digest, encoded_length) ||
        !CryptoProvider::constantTimeEqual(
            current_digest, observation.v4_digest,
            sizeof(current_digest)) ||
        !hashLanResults(state_->lan_results, before_results_digest) ||
        !writer_barrier_->enterV4ReservationBoundary(
            observation.binding, envelope.message_id)) {
        CryptoProvider::secureZero(current_digest,
                                   sizeof(current_digest));
        CryptoProvider::secureZero(before_results_digest,
                                   sizeof(before_results_digest));
        return false;
    }

    // From this point a reported error may hide a durable v4 commit.  The
    // barrier stays latched and the caller must reboot into sticky recovery.
    reservation_boundary_crossed_ = true;
    commit_outcome_ambiguous_ = true;
    binding_ = observation.binding;
    operation_id_ = envelope.message_id;
    state_->pairing.next_transmit_sequence =
        reserved_begin + required_transmit_sequences;
    if (atomic_store_->commit(*blob_store_, *state_) !=
            StateCodecStatus::Ok) {
        (void)atomic_store_->load(*blob_store_, *state_);
        CryptoProvider::secureZero(current_digest,
                                   sizeof(current_digest));
        CryptoProvider::secureZero(before_results_digest,
                                   sizeof(before_results_digest));
        return false;
    }

    if (atomic_store_->load(*blob_store_, *state_) != StateCodecStatus::Ok) {
        CryptoProvider::secureZero(current_digest,
                                   sizeof(current_digest));
        CryptoProvider::secureZero(before_results_digest,
                                   sizeof(before_results_digest));
        return false;
    }
    uint8_t frozen_digest[32] = {};
    const bool exact =
        state_->storage_generation == before_generation + 1U &&
        state_->pairing.next_receive_sequence == before_receive &&
        state_->pairing.next_transmit_sequence ==
            reserved_begin + required_transmit_sequences &&
        core::fixedBytesEqual(state_->provisioning.board_id,
                              observation.binding.board_id) &&
        core::fixedBytesEqual(state_->pairing.credential_id,
                              observation.binding.pairing_credential_id) &&
        state_->pairing.key_id ==
            observation.binding.credential_key_id &&
        state_->pairing.epoch == observation.binding.credential_epoch &&
        state_->pairing.credential_generation ==
            observation.pairing_credential_generation &&
        hashLanResults(state_->lan_results, after_results_digest) &&
        CryptoProvider::constantTimeEqual(
            before_results_digest, after_results_digest,
            sizeof(before_results_digest)) &&
        hashCurrentState(frozen_digest, encoded_length) &&
        CryptoProvider::constantTimeEqual(
            frozen_digest, observation.expected_frozen_v4_digest,
            sizeof(frozen_digest));
    CryptoProvider::secureZero(current_digest, sizeof(current_digest));
    CryptoProvider::secureZero(before_results_digest,
                               sizeof(before_results_digest));
    CryptoProvider::secureZero(after_results_digest,
                               sizeof(after_results_digest));
    if (!exact) {
        CryptoProvider::secureZero(frozen_digest,
                                   sizeof(frozen_digest));
        return false;
    }

    commit_outcome_ambiguous_ = false;
    frozen_v4_generation_ = state_->storage_generation;
    frozen_session_serial_ = observation.binding.session_serial;
    memcpy(frozen_v4_digest_, frozen_digest,
           sizeof(frozen_v4_digest_));
    output.campaign.board_id = state_->provisioning.board_id;
    output.campaign.board_epoch = state_->board_epoch;
    output.campaign.pairing_credential_id =
        state_->pairing.credential_id;
    output.campaign.credential_key_id = state_->pairing.key_id;
    output.campaign.credential_generation =
        state_->pairing.credential_generation;
    output.campaign.credential_epoch = state_->pairing.epoch;
    output.campaign.frozen_v4_generation = frozen_v4_generation_;
    memcpy(output.campaign.frozen_v4_digest, frozen_v4_digest_,
           sizeof(output.campaign.frozen_v4_digest));
    memcpy(output.campaign.signed_manifest_digest,
           signed_manifest_digest,
           sizeof(output.campaign.signed_manifest_digest));
    output.campaign.root_campaign_operation_id =
        request.campaign_operation_id;
    output.ingress_plane = ingress_plane;
    output.initial_attempt_operation_id = envelope.message_id;
    output.initial_session_serial = state_->storage_generation;
    output.frozen_v4_receive_floor = before_receive;
    output.migration_open_sequence = envelope.sequence;
    output.reserved_transmit_begin = reserved_begin;
    output.reserved_transmit_end =
        reserved_begin + required_transmit_sequences;
    CryptoProvider::secureZero(frozen_digest, sizeof(frozen_digest));
    return true;
}

bool ProductionRole1MigrationLanPlatformOps::recoverPreFreezeIntent(
    const Role1MigrationTransportPreFreezeIntent &intent,
    Role1MigrationTransportPreparation &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    uint8_t current_digest[32] = {};
    uint8_t before_results_digest[32] = {};
    uint8_t after_results_digest[32] = {};
    size_t encoded_length = 0;
    const Role1MigrationTransportCampaignBinding &campaign =
        intent.expected_frozen_campaign;
    const bool structural = ready() &&
        !reservation_boundary_crossed_ &&
        intent.expected_old_v4_generation != 0 &&
        intent.expected_old_v4_generation != UINT64_MAX &&
        campaign.frozen_v4_generation ==
            intent.expected_old_v4_generation + 1U &&
        intent.initial_session_serial == campaign.frozen_v4_generation &&
        intent.frozen_v4_receive_floor != 0 &&
        intent.migration_open_sequence != 0 &&
        intent.migration_open_sequence < UINT64_MAX - 1U &&
        (intent.ingress_plane ==
             Role1MaintenanceIngressPlane::LegacyApplicationSession ||
         intent.ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession) &&
        (intent.ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession ||
         intent.migration_open_sequence ==
             intent.frozen_v4_receive_floor) &&
        intent.reserved_transmit_begin != 0 &&
        intent.reserved_transmit_begin <= UINT64_MAX -
            kRole1MigrationTransportRequiredTransmitReservation &&
        intent.reserved_transmit_end == intent.reserved_transmit_begin +
            kRole1MigrationTransportRequiredTransmitReservation &&
        core::fixedBytesEqual(campaign.board_id,
                              state_->provisioning.board_id) &&
        campaign.board_epoch == state_->board_epoch &&
        core::fixedBytesEqual(campaign.pairing_credential_id,
                              state_->pairing.credential_id) &&
        campaign.credential_key_id == state_->pairing.key_id &&
        campaign.credential_generation ==
            state_->pairing.credential_generation &&
        campaign.credential_epoch == state_->pairing.epoch &&
        state_->pairing.next_receive_sequence ==
            intent.frozen_v4_receive_floor &&
        writer_barrier_->stickyPreFreezeRecoveryBoundaryLive(intent) &&
        hashCurrentState(current_digest, encoded_length) &&
        hashLanResults(state_->lan_results, before_results_digest);
    if (!structural) {
        CryptoProvider::secureZero(current_digest, sizeof(current_digest));
        CryptoProvider::secureZero(before_results_digest,
                                   sizeof(before_results_digest));
        return false;
    }
    const bool old_root =
        state_->storage_generation == intent.expected_old_v4_generation &&
        state_->pairing.next_transmit_sequence ==
            intent.reserved_transmit_begin &&
        CryptoProvider::constantTimeEqual(
            current_digest, intent.expected_old_v4_digest,
            sizeof(current_digest));
    const bool frozen_root =
        state_->storage_generation == campaign.frozen_v4_generation &&
        state_->pairing.next_transmit_sequence ==
            intent.reserved_transmit_end &&
        CryptoProvider::constantTimeEqual(
            current_digest, campaign.frozen_v4_digest,
            sizeof(current_digest));
    if (old_root == frozen_root) {
        CryptoProvider::secureZero(current_digest, sizeof(current_digest));
        CryptoProvider::secureZero(before_results_digest,
                                   sizeof(before_results_digest));
        return false;
    }

    reservation_boundary_crossed_ = true;
    commit_outcome_ambiguous_ = old_root;
    operation_id_ = intent.initial_attempt_operation_id;
    if (old_root) {
        state_->pairing.next_transmit_sequence =
            intent.reserved_transmit_end;
        if (atomic_store_->commit(*blob_store_, *state_) !=
                StateCodecStatus::Ok ||
            atomic_store_->load(*blob_store_, *state_) !=
                StateCodecStatus::Ok) {
            (void)atomic_store_->load(*blob_store_, *state_);
            CryptoProvider::secureZero(current_digest,
                                       sizeof(current_digest));
            CryptoProvider::secureZero(before_results_digest,
                                       sizeof(before_results_digest));
            return false;
        }
    }

    size_t final_length = 0;
    const bool exact =
        state_->storage_generation == campaign.frozen_v4_generation &&
        state_->pairing.next_receive_sequence ==
            intent.frozen_v4_receive_floor &&
        state_->pairing.next_transmit_sequence ==
            intent.reserved_transmit_end &&
        hashCurrentState(current_digest, final_length) &&
        CryptoProvider::constantTimeEqual(
            current_digest, campaign.frozen_v4_digest,
            sizeof(current_digest)) &&
        hashLanResults(state_->lan_results, after_results_digest) &&
        CryptoProvider::constantTimeEqual(
            before_results_digest, after_results_digest,
            sizeof(before_results_digest));
    CryptoProvider::secureZero(current_digest, sizeof(current_digest));
    CryptoProvider::secureZero(before_results_digest,
                               sizeof(before_results_digest));
    CryptoProvider::secureZero(after_results_digest,
                               sizeof(after_results_digest));
    if (!exact) return false;

    frozen_v4_generation_ = campaign.frozen_v4_generation;
    memcpy(frozen_v4_digest_, campaign.frozen_v4_digest,
           sizeof(frozen_v4_digest_));
    frozen_session_serial_ = intent.initial_session_serial;
    commit_outcome_ambiguous_ = false;
    frozen_ = true;
    output.campaign = campaign;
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

bool ProductionRole1MigrationLanPlatformOps::authenticateStickyResume(
    const LanEnvelope &envelope,
    const LanMigrationResumeRequest &request,
    const uint8_t *exact_request,
    size_t exact_request_length,
    const uint8_t tls_leaf_sha256[32],
    const Role1MigrationTransportCampaignBinding &campaign,
    Role1MaintenanceIngressPlane ingress_plane,
    uint64_t expected_receive_sequence,
    uint64_t previous_session_serial,
    Role1MigrationStickyResumeObservation &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    uint8_t current_digest[32] = {};
    uint8_t payload_hash[32] = {};
    size_t encoded_length = 0;
    Role1MigrationAuthenticatedSessionBinding binding = {};
    const bool root_matches = ready() &&
        state_->storage_generation == campaign.frozen_v4_generation &&
        hashCurrentState(current_digest, encoded_length) &&
        CryptoProvider::constantTimeEqual(
            current_digest, campaign.frozen_v4_digest,
            sizeof(current_digest));
    const LanStatus authenticated = root_matches
        ? authenticateMigrationResumeRequest(
            *state_, envelope, request, exact_request,
            exact_request_length, tls_leaf_sha256,
            campaign, ingress_plane,
            expected_receive_sequence, previous_session_serial,
            binding, payload_hash)
        : LanStatus::AuthenticationFailure;
    const bool bound = authenticated == LanStatus::Ok &&
        writer_barrier_->bindStickyAuthenticatedSession(
            binding, request.attempt_operation_id);
    CryptoProvider::secureZero(current_digest, sizeof(current_digest));
    CryptoProvider::secureZero(payload_hash, sizeof(payload_hash));
    if (!bound) {
        CryptoProvider::secureZero(&binding, sizeof(binding));
        return false;
    }
    binding_ = binding;
    operation_id_ = request.attempt_operation_id;
    frozen_v4_generation_ = campaign.frozen_v4_generation;
    frozen_session_serial_ = binding.session_serial;
    memcpy(frozen_v4_digest_, campaign.frozen_v4_digest,
           sizeof(frozen_v4_digest_));
    reservation_boundary_crossed_ = true;
    frozen_ = true;
    output.binding = binding;
    output.board_revision = state_->board_revision;
    output.pairing_credential_generation =
        state_->pairing.credential_generation;
    CryptoProvider::secureZero(&binding, sizeof(binding));
    return true;
}

bool ProductionRole1MigrationLanPlatformOps::bindFreshAuthenticatedAttempt(
    const Role1MigrationTransportRecord &record,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &attempt_operation_id,
    uint64_t authenticated_hello_sequence
) {
    return ready() && frozen_ && writer_barrier_ != nullptr &&
        bindingEqual(binding_, binding) &&
        requestIdEqual(operation_id_, attempt_operation_id) &&
        writer_barrier_->bindStickyAuthenticatedTransportAttempt(
            record, binding, attempt_operation_id,
            authenticated_hello_sequence);
}

bool ProductionRole1MigrationLanPlatformOps::
rejectFreshAuthenticatedAttempt() {
    return writer_barrier_ != nullptr &&
        writer_barrier_->rejectStickyAuthenticatedTransportAttempt();
}

bool ProductionRole1MigrationLanPlatformOps::stateMatchesFrozenRoot() {
    // Once the continuation holds the persistent scratch lease, re-encoding
    // would either fail or violate ownership.  The reservation readback digest
    // plus the live writer barrier make generation immutability authoritative.
    return ready() && reservation_boundary_crossed_ &&
        frozen_v4_generation_ != 0 &&
        frozen_session_serial_ != 0 &&
        state_->storage_generation == frozen_v4_generation_ &&
        binding_.session_serial == frozen_session_serial_ &&
        frozen_session_serial_ >= frozen_v4_generation_ &&
        core::fixedBytesEqual(state_->provisioning.board_id,
                              binding_.board_id) &&
        core::fixedBytesEqual(state_->pairing.credential_id,
                              binding_.pairing_credential_id) &&
        state_->pairing.key_id == binding_.credential_key_id &&
        state_->pairing.epoch == binding_.credential_epoch;
}

bool ProductionRole1MigrationLanPlatformOps::revalidateFrozenSession(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &attempt_operation_id
) {
    return frozen_ && stateMatchesFrozenRoot() &&
        bindingEqual(binding_, binding) &&
        requestIdEqual(operation_id_, attempt_operation_id) &&
        writer_barrier_->frozenSessionLive(binding, attempt_operation_id);
}

bool ProductionRole1MigrationLanPlatformOps::makeFrozenOutboundEnvelope(
    LanMessageType type,
    const core::RequestId &correlation_id,
    uint64_t sequence,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    LanOutboundEnvelope &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    const uint64_t now_ms = ready()
        ? entropy_clock_->trustedEpochMilliseconds() : 0;
    if (!outboundTypeAllowed(type) || sequence == 0 || now_ms == 0 ||
        core::fixedBytesAreZero(correlation_id) ||
        !revalidateFrozenSession(binding, operation_id_) ||
        !entropy_clock_->randomUuid(output.message_id)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }
    output.type = type;
    output.has_correlation_id = true;
    output.correlation_id = correlation_id;
    output.board_id = binding.board_id;
    output.pairing_credential_id = binding.pairing_credential_id;
    output.key_id = binding.credential_key_id;
    output.epoch = binding.credential_epoch;
    output.sequence = sequence;
    output.session_nonce = binding.session_nonce;
    output.sent_at_ms = now_ms;
    output.expires_at_ms = core::saturatingAddMilliseconds(
        now_ms, kMigrationLanEnvelopeLifetimeMs);
    return output.expires_at_ms > output.sent_at_ms;
}

LanStatus ProductionRole1MigrationLanPlatformOps::
serializeFreshMandatorySnapshot(
    const LanOutboundEnvelope &envelope,
    uint64_t expected_board_revision,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (output == nullptr || capacity == 0 ||
        expected_board_revision == 0 ||
        state_->board_revision != expected_board_revision ||
        !stateMatchesFrozenRoot() ||
        !core::fixedBytesEqual(envelope.board_id, binding_.board_id) ||
        !writer_barrier_->frozenSessionLive(binding_, operation_id_)) {
        return LanStatus::InvalidState;
    }
    return serializeSnapshot(
        envelope, *state_, output, capacity, length);
}

bool ProductionRole1MigrationLanPlatformOps::
beginAuthenticatedWriterFreeze(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id
) {
    if (!stateMatchesFrozenRoot() || !bindingEqual(binding_, binding) ||
        !requestIdEqual(operation_id_, operation_id) ||
        !writer_barrier_->freezeAllNormalWriters(binding, operation_id)) {
        return false;
    }
    frozen_ = true;
    return true;
}

bool ProductionRole1MigrationLanPlatformOps::
revalidateAuthenticatedWriterFreeze(
    const core::RequestId &operation_id
) {
    return revalidateFrozenSession(binding_, operation_id);
}

void ProductionRole1MigrationLanPlatformOps::
finishAuthenticatedWriterFreeze(
    const core::RequestId &operation_id,
    bool keep_frozen
) {
    if (!requestIdEqual(operation_id_, operation_id) ||
        writer_barrier_ == nullptr) {
        return;
    }
    // Once the exact reservation committed, only the boot-time typed floor
    // reconciliation controller may release normal writers.  A continuation
    // callback cannot turn a post-commit failure into same-boot reopen.
    const bool effective_keep_frozen =
        keep_frozen || reservation_boundary_crossed_;
    writer_barrier_->finishFrozenSession(
        operation_id, effective_keep_frozen);
    if (!effective_keep_frozen) clearSession();
}

bool ProductionRole1MigrationLanPlatformOps::
reservationBoundaryCrossed() const {
    return reservation_boundary_crossed_;
}

bool ProductionRole1MigrationLanPlatformOps::commitOutcomeAmbiguous() const {
    return commit_outcome_ambiguous_;
}

void ProductionRole1MigrationLanPlatformOps::clearSession() {
    CryptoProvider::secureZero(&binding_, sizeof(binding_));
    core::clearFixedBytes(operation_id_);
    CryptoProvider::secureZero(frozen_v4_digest_,
                               sizeof(frozen_v4_digest_));
    frozen_v4_generation_ = 0;
    frozen_session_serial_ = 0;
    reservation_boundary_crossed_ = false;
    commit_outcome_ambiguous_ = false;
    frozen_ = false;
}

ProductionRole1MigrationLanServicePort::
ProductionRole1MigrationLanServicePort(
    ProductionRole1MigrationTransportService &service
) : service_(service) {}

bool ProductionRole1MigrationLanServicePort::bindWireWorkspace(
    Role1MigrationTransportWireWorkspace &workspace
) {
    return service_.bindWireWorkspace(workspace);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::initialize() {
    return service_.initializeFromJournal();
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::preflightInitial(
    const uint8_t *json, size_t length,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    uint64_t monotonic, uint64_t epoch,
    Role1MaintenanceIngressPlane ingress_plane
) {
    return service_.preflightAuthenticatedInitialOpen(
        json, length, binding, monotonic, epoch, ingress_plane);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::acceptInitial(
    const uint8_t *json, size_t length,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    uint64_t monotonic, uint64_t epoch,
    Role1MaintenanceIngressPlane ingress_plane
) {
    return service_.acceptAuthenticatedInitialOpen(
        json, length, binding, monotonic, epoch, ingress_plane);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::acceptResume(
    const uint8_t *json, size_t length,
    const uint8_t tls_leaf_sha256[32],
    uint64_t monotonic, uint64_t epoch
) {
    return service_.acceptAuthenticatedStickyResume(
        json, length, tls_leaf_sha256, monotonic, epoch);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::beginExactWrite(
    Role1MigrationExactWritePump &pump
) {
    return service_.beginRequiredExactWrite(pump);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::pumpExactWrite(
    Role1MigrationTlsExactWriteIo &io
) {
    return service_.pumpRequiredExactWrite(io);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::pumpReciprocalClose(
    Role1MigrationTlsReciprocalCloseIo &io
) {
    return service_.pumpTerminalReciprocalClose(io);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::receiveRaw(
    const uint8_t *bytes, size_t length, uint64_t now, size_t &consumed
) {
    return service_.receiveRawAuthenticatedBytes(
        bytes, length, now, consumed);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::disconnect(uint64_t now) {
    return service_.disconnect(now);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanServicePort::tick(uint64_t now) {
    return service_.tick(now);
}

Role1MigrationTransportServiceState
ProductionRole1MigrationLanServicePort::state() const {
    return service_.state();
}

bool ProductionRole1MigrationLanServicePort::restartPermitted() const {
    return service_.restartPermitted();
}

bool ProductionRole1MigrationLanServicePort::
recoveryRestartRequired() const {
    return service_.recoveryRestartRequired();
}

bool ProductionRole1MigrationLanServicePort::
initialOpenJournalAbsent() const {
    return service_.initialOpenJournalAbsent();
}

bool ProductionRole1MigrationLanServicePort::initialOpenCommitEvidence(
    const core::RequestId &campaign_operation_id,
    const core::RequestId &attempt_operation_id,
    const uint8_t artifact_hash[32],
    uint8_t journal_hash[32]
) const {
    return service_.initialOpenCommitEvidence(
        campaign_operation_id, attempt_operation_id,
        artifact_hash, journal_hash);
}

ProductionRole1MigrationLanTransport::
ProductionRole1MigrationLanTransport(
    Role1MigrationLanServicePort &service
) : service_(service), shared_workspace_(nullptr),
    pump_storage_{}, pump_(nullptr), pump_begun_(false),
    shutdown_confirmed_(false), pending_restart_signal_(false),
    restart_requested_(false),
    state_(Role1MigrationLanTransportState::Uninitialized),
    status_(Role1MigrationLanTransportStatus::Ok) {}

ProductionRole1MigrationLanTransport::
~ProductionRole1MigrationLanTransport() {
    (void)abandonServiceBeforePumpDestruction(0);
    CryptoProvider::secureZero(pump_storage_, sizeof(pump_storage_));
}

bool ProductionRole1MigrationLanTransport::serviceAttemptMayBeActive() const {
    const Role1MigrationTransportServiceState service_state = service_.state();
    return service_state ==
            Role1MigrationTransportServiceState::HelloResultWriteRequired ||
        service_state == Role1MigrationTransportServiceState::
            MandatorySnapshotWriteRequired ||
        service_state ==
            Role1MigrationTransportServiceState::ReadyWriteRequired ||
        service_state ==
            Role1MigrationTransportServiceState::RawArtifactStreaming ||
        service_state == Role1MigrationTransportServiceState::
            TerminalResultWriteRequired ||
        service_state == Role1MigrationTransportServiceState::
            TerminalReciprocalCloseRequired;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationLanTransport::
abandonServiceBeforePumpDestruction(uint64_t now_monotonic_ms) {
    Role1MigrationTransportServiceStatus disconnected =
        Role1MigrationTransportServiceStatus::InvalidState;
    // The service holds a non-owning pointer to the placement-new pump.  It is
    // the journal outcome owner, so every active teardown must persist an
    // abandon decision while that object is still alive.
    if (pump_ != nullptr || serviceAttemptMayBeActive()) {
        disconnected = service_.disconnect(now_monotonic_ms);
    }
    destroyPump();
    return disconnected;
}

void ProductionRole1MigrationLanTransport::destroyPump() {
    if (pump_ != nullptr) {
        pump_->~Role1MigrationExactWritePump();
        pump_ = nullptr;
    }
    pump_begun_ = false;
    CryptoProvider::secureZero(pump_storage_, sizeof(pump_storage_));
}

Role1MigrationExactWritePump &
ProductionRole1MigrationLanTransport::freshPump() {
    destroyPump();
    pump_ = new (pump_storage_) Role1MigrationExactWritePump();
    return *pump_;
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::mapServiceStatus(
    Role1MigrationTransportServiceStatus service_status
) {
    const Role1MigrationTransportServiceState service_state =
        service_.state();
    if (service_.recoveryRestartRequired()) {
        pending_restart_signal_ = true;
        state_ = Role1MigrationLanTransportState::FrozenShutdownRequired;
        status_ = Role1MigrationLanTransportStatus::NeedFrozenShutdown;
        return status_;
    }
    if (service_status ==
            Role1MigrationTransportServiceStatus::KeepFrozen ||
        service_state ==
            Role1MigrationTransportServiceState::KeepFrozenHandoff) {
        pending_restart_signal_ = service_.restartPermitted();
        state_ = Role1MigrationLanTransportState::FrozenShutdownRequired;
        status_ = Role1MigrationLanTransportStatus::NeedFrozenShutdown;
        return status_;
    }
    if (service_status ==
        Role1MigrationTransportServiceStatus::WantRead) {
        status_ = Role1MigrationLanTransportStatus::WantRead;
        return status_;
    }
    if (service_status ==
        Role1MigrationTransportServiceStatus::WantWrite) {
        status_ = Role1MigrationLanTransportStatus::WantWrite;
        return status_;
    }
    if (service_state ==
            Role1MigrationTransportServiceState::InitialOpenAllowed) {
        state_ = Role1MigrationLanTransportState::
            NormalAuthenticatedOpenOnly;
    } else if (service_state ==
            Role1MigrationTransportServiceState::StickyResumeRequired) {
        state_ = Role1MigrationLanTransportState::
            StickyAwaitingAuthentication;
    } else if (service_state ==
            Role1MigrationTransportServiceState::HelloResultWriteRequired ||
        service_state == Role1MigrationTransportServiceState::
            MandatorySnapshotWriteRequired ||
        service_state ==
            Role1MigrationTransportServiceState::ReadyWriteRequired ||
        service_state == Role1MigrationTransportServiceState::
            TerminalResultWriteRequired) {
        state_ = Role1MigrationLanTransportState::ExactOutput;
    } else if (service_state == Role1MigrationTransportServiceState::
            RawArtifactStreaming) {
        state_ = Role1MigrationLanTransportState::RawArtifactInput;
    } else if (service_state == Role1MigrationTransportServiceState::
            TerminalReciprocalCloseRequired) {
        state_ = Role1MigrationLanTransportState::
            TerminalReciprocalClose;
    } else if (service_state ==
            Role1MigrationTransportServiceState::Reconciled) {
        state_ = Role1MigrationLanTransportState::Reconciled;
    } else if (service_state ==
            Role1MigrationTransportServiceState::Faulted) {
        state_ = Role1MigrationLanTransportState::Faulted;
    }

    switch (service_status) {
        case Role1MigrationTransportServiceStatus::Ok:
            status_ = (state_ == Role1MigrationLanTransportState::
                           NormalAuthenticatedOpenOnly ||
                       state_ == Role1MigrationLanTransportState::
                           StickyAwaitingAuthentication)
                ? Role1MigrationLanTransportStatus::NeedFramedInput
                : Role1MigrationLanTransportStatus::Ok;
            break;
        case Role1MigrationTransportServiceStatus::NeedExactWrite:
            status_ = Role1MigrationLanTransportStatus::NeedExactOutput;
            break;
        case Role1MigrationTransportServiceStatus::NeedRawArtifactBytes:
            status_ = Role1MigrationLanTransportStatus::NeedRawInput;
            break;
        case Role1MigrationTransportServiceStatus::
                TerminalReciprocalCloseRequired:
            status_ = Role1MigrationLanTransportStatus::WantWrite;
            break;
        case Role1MigrationTransportServiceStatus::InvalidArgument:
        case Role1MigrationTransportServiceStatus::InvalidState:
            status_ = Role1MigrationLanTransportStatus::InvalidState;
            break;
        case Role1MigrationTransportServiceStatus::LanRejected:
        case Role1MigrationTransportServiceStatus::AuthenticationRejected:
        case Role1MigrationTransportServiceStatus::ManifestRejected:
        case Role1MigrationTransportServiceStatus::FrozenObservationRejected:
            status_ = Role1MigrationLanTransportStatus::Rejected;
            break;
        default:
            status_ = Role1MigrationLanTransportStatus::ServiceFailure;
            break;
    }
    return status_;
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::initialize() {
    if (state_ != Role1MigrationLanTransportState::Uninitialized) {
        status_ = Role1MigrationLanTransportStatus::InvalidState;
        return status_;
    }
    return mapServiceStatus(service_.initialize());
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::acceptNormalAuthenticatedOpen(
    const uint8_t *json,
    size_t json_length,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    bool mandatory_snapshot_fully_written,
    uint64_t now_monotonic_ms,
    uint64_t now_epoch_ms,
    Role1MaintenanceIngressPlane ingress_plane
) {
    if (state_ != Role1MigrationLanTransportState::
            NormalAuthenticatedOpenOnly ||
        (ingress_plane !=
             Role1MaintenanceIngressPlane::LegacyApplicationSession &&
         ingress_plane !=
             Role1MaintenanceIngressPlane::DirectMaintenanceSession) ||
        (ingress_plane ==
             Role1MaintenanceIngressPlane::LegacyApplicationSession &&
         !mandatory_snapshot_fully_written)) {
        status_ = Role1MigrationLanTransportStatus::InvalidState;
        return status_;
    }
    return mapServiceStatus(service_.acceptInitial(
        json, json_length, binding, now_monotonic_ms, now_epoch_ms,
        ingress_plane));
}

bool ProductionRole1MigrationLanTransport::
preflightNormalAuthenticatedOpen(
    const uint8_t *json,
    size_t json_length,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    uint64_t now_monotonic_ms,
    uint64_t now_epoch_ms,
    Role1MaintenanceIngressPlane ingress_plane
) {
    if (state_ != Role1MigrationLanTransportState::
            NormalAuthenticatedOpenOnly ||
        ingress_plane !=
            Role1MaintenanceIngressPlane::DirectMaintenanceSession) {
        return false;
    }
    return service_.preflightInitial(
               json, json_length, binding, now_monotonic_ms,
               now_epoch_ms, ingress_plane) ==
        Role1MigrationTransportServiceStatus::Ok;
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::acceptStickyResume(
    const uint8_t *json,
    size_t json_length,
    const uint8_t tls_leaf_sha256[32],
    uint64_t now_monotonic_ms,
    uint64_t now_epoch_ms
) {
    if (state_ != Role1MigrationLanTransportState::
            StickyAwaitingAuthentication) {
        status_ = Role1MigrationLanTransportStatus::InvalidState;
        return status_;
    }
    return mapServiceStatus(service_.acceptResume(
        json, json_length, tls_leaf_sha256,
        now_monotonic_ms, now_epoch_ms));
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::pumpExactOutput(
    Role1MigrationTlsExactWriteIo &write_io,
    Role1MigrationTlsReciprocalCloseIo &close_io
) {
    if (state_ == Role1MigrationLanTransportState::
            TerminalReciprocalClose) {
        const Role1MigrationTransportServiceStatus result =
            service_.pumpReciprocalClose(close_io);
        if (result != Role1MigrationTransportServiceStatus::WantRead &&
            result != Role1MigrationTransportServiceStatus::WantWrite) {
            destroyPump();
        }
        return mapServiceStatus(result);
    }
    if (state_ != Role1MigrationLanTransportState::ExactOutput) {
        status_ = Role1MigrationLanTransportStatus::InvalidState;
        return status_;
    }
    if (!pump_begun_) {
        Role1MigrationExactWritePump &pump = freshPump();
        const Role1MigrationTransportServiceStatus begun =
            service_.beginExactWrite(pump);
        if (begun != Role1MigrationTransportServiceStatus::Ok) {
            destroyPump();
            return mapServiceStatus(begun);
        }
        pump_begun_ = true;
    }
    const Role1MigrationTransportServiceStatus result =
        service_.pumpExactWrite(write_io);
    if (result != Role1MigrationTransportServiceStatus::WantRead &&
        result != Role1MigrationTransportServiceStatus::WantWrite &&
        result != Role1MigrationTransportServiceStatus::
            TerminalReciprocalCloseRequired) {
        destroyPump();
    }
    return mapServiceStatus(result);
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::receiveRaw(
    const uint8_t *bytes,
    size_t length,
    uint64_t now_monotonic_ms,
    size_t &consumed
) {
    consumed = 0;
    if (state_ != Role1MigrationLanTransportState::RawArtifactInput ||
        bytes == nullptr || length == 0) {
        status_ = Role1MigrationLanTransportStatus::InvalidState;
        return status_;
    }
    const Role1MigrationTransportServiceStatus result =
        service_.receiveRaw(
            bytes, length, now_monotonic_ms, consumed);
    if (consumed > length ||
        (consumed != length && result !=
            Role1MigrationTransportServiceStatus::NeedRawArtifactBytes)) {
        // The runtime may have crossed phase 12 and revoked its mutation
        // permit before reporting a partial parser consumption.  Always map
        // the service's restart latch before applying transport accounting;
        // otherwise this direct ProtocolFault return would discard the only
        // safe-restart signal and reopen sticky authentication in this boot.
        const Role1MigrationLanTransportStatus mapped =
            mapServiceStatus(result);
        if (service_.recoveryRestartRequired()) return mapped;
        status_ = Role1MigrationLanTransportStatus::ProtocolFault;
        state_ = Role1MigrationLanTransportState::Faulted;
        return status_;
    }
    return mapServiceStatus(result);
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::disconnect(
    uint64_t now_monotonic_ms
) {
    // The service is the journal outcome owner and still holds active_pump_.
    // It must first consume the disconnect through that live object (including
    // Pending exact-write/reciprocal-close abandonment) before this transport
    // destroys the placement-new storage.
    const Role1MigrationTransportServiceStatus disconnected =
        abandonServiceBeforePumpDestruction(now_monotonic_ms);
    return mapServiceStatus(disconnected);
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::tick(uint64_t now_monotonic_ms) {
    return mapServiceStatus(service_.tick(now_monotonic_ms));
}

bool ProductionRole1MigrationLanTransport::frozenShutdownRequired() const {
    return state_ == Role1MigrationLanTransportState::
        FrozenShutdownRequired && !shutdown_confirmed_;
}

bool ProductionRole1MigrationLanTransport::
confirmFrozenTransportShutdownAndPiiScrub() {
    if (!frozenShutdownRequired()) return false;
    shutdown_confirmed_ = true;
    restart_requested_ = pending_restart_signal_;
    status_ = restart_requested_
        ? Role1MigrationLanTransportStatus::RestartSignaled
        : Role1MigrationLanTransportStatus::NeedFrozenShutdown;
    return true;
}

bool ProductionRole1MigrationLanTransport::restartRequested() const {
    return restart_requested_;
}

void ProductionRole1MigrationLanTransport::
reportPlatformResourceFailure() {
    if (state_ == Role1MigrationLanTransportState::
            StickyAwaitingAuthentication ||
        state_ == Role1MigrationLanTransportState::ExactOutput ||
        state_ == Role1MigrationLanTransportState::RawArtifactInput ||
        state_ == Role1MigrationLanTransportState::
            TerminalReciprocalClose) {
        (void)abandonServiceBeforePumpDestruction(0);
        pending_restart_signal_ = true;
        shutdown_confirmed_ = false;
        state_ = Role1MigrationLanTransportState::FrozenShutdownRequired;
        status_ = Role1MigrationLanTransportStatus::NeedFrozenShutdown;
        return;
    }
    (void)abandonServiceBeforePumpDestruction(0);
    state_ = Role1MigrationLanTransportState::Faulted;
    status_ = Role1MigrationLanTransportStatus::ServiceFailure;
}

void ProductionRole1MigrationLanTransport::
reportMaintenanceAdmissionFinalizationFailure() {
    if (state_ == Role1MigrationLanTransportState::Uninitialized) {
        state_ = Role1MigrationLanTransportState::Faulted;
        status_ = Role1MigrationLanTransportStatus::ServiceFailure;
        return;
    }
    if (!frozenShutdownRequired()) {
        (void)abandonServiceBeforePumpDestruction(0);
    }
    pending_restart_signal_ = true;
    restart_requested_ = false;
    shutdown_confirmed_ = false;
    state_ = Role1MigrationLanTransportState::FrozenShutdownRequired;
    status_ = Role1MigrationLanTransportStatus::NeedFrozenShutdown;
}

bool ProductionRole1MigrationLanTransport::stickyResumeOnly() const {
    return state_ == Role1MigrationLanTransportState::
        StickyAwaitingAuthentication;
}

bool ProductionRole1MigrationLanTransport::exactOutputRequired() const {
    return state_ == Role1MigrationLanTransportState::ExactOutput ||
        state_ == Role1MigrationLanTransportState::
            TerminalReciprocalClose;
}

bool ProductionRole1MigrationLanTransport::rawInputPermitted() const {
    return state_ == Role1MigrationLanTransportState::RawArtifactInput;
}

Role1MigrationLanTransportState
ProductionRole1MigrationLanTransport::state() const {
    return state_;
}

Role1MigrationLanTransportStatus
ProductionRole1MigrationLanTransport::status() const {
    return status_;
}

bool ProductionRole1MigrationLanTransport::
initialOpenJournalAbsent() const {
    return service_.initialOpenJournalAbsent();
}

bool ProductionRole1MigrationLanTransport::initialOpenCommitEvidence(
    const core::RequestId &campaign_operation_id,
    const core::RequestId &attempt_operation_id,
    const uint8_t artifact_hash[32],
    uint8_t journal_hash[32]
) const {
    return service_.initialOpenCommitEvidence(
        campaign_operation_id, attempt_operation_id,
        artifact_hash, journal_hash);
}

bool ProductionRole1MigrationLanTransport::bindBridgeOwnedWorkspace(
    Role1MigrationTransportWireWorkspace &workspace
) {
    if (shared_workspace_ != nullptr ||
        state_ == Role1MigrationLanTransportState::Faulted ||
        state_ == Role1MigrationLanTransportState::FrozenShutdownRequired ||
        !service_.bindWireWorkspace(workspace)) {
        return false;
    }
    shared_workspace_ = &workspace;
    return true;
}

StrictRole1MigrationTlsIo::StrictRole1MigrationTlsIo(
    Role1MigrationTlsPrimitiveIo &primitive
) : primitive_(primitive), local_close_notify_flushed_(false) {}

Role1MigrationTlsWriteResult
StrictRole1MigrationTlsIo::writeRole1MigrationWireBytes(
    const uint8_t *wire_bytes,
    size_t wire_length
) {
    if (wire_bytes == nullptr || wire_length == 0) {
        return {Role1MigrationTlsWriteDisposition::Failure, -1};
    }
    const Role1MigrationTlsPrimitiveResult result =
        primitive_.writeOnce(wire_bytes, wire_length);
    switch (result.disposition) {
        case Role1MigrationTlsPrimitiveDisposition::Progress:
            return result.transferred > 0
                ? Role1MigrationTlsWriteResult{
                    Role1MigrationTlsWriteDisposition::Progress,
                    result.transferred}
                : Role1MigrationTlsWriteResult{
                    Role1MigrationTlsWriteDisposition::Failure, -1};
        case Role1MigrationTlsPrimitiveDisposition::WantRead:
            return {Role1MigrationTlsWriteDisposition::WantRead, 0};
        case Role1MigrationTlsPrimitiveDisposition::WantWrite:
            return {Role1MigrationTlsWriteDisposition::WantWrite, 0};
        case Role1MigrationTlsPrimitiveDisposition::Eof:
            return {Role1MigrationTlsWriteDisposition::Eof, 0};
        default:
            return {Role1MigrationTlsWriteDisposition::Failure, -1};
    }
}

Role1MigrationTlsCloseDisposition
StrictRole1MigrationTlsIo::continueRole1MigrationReciprocalClose() {
    if (!local_close_notify_flushed_) {
        const Role1MigrationTlsPrimitiveResult local =
            primitive_.flushLocalCloseNotify();
        if (local.disposition ==
                Role1MigrationTlsPrimitiveDisposition::WantRead) {
            return Role1MigrationTlsCloseDisposition::WantRead;
        }
        if (local.disposition ==
                Role1MigrationTlsPrimitiveDisposition::WantWrite) {
            return Role1MigrationTlsCloseDisposition::WantWrite;
        }
        if (local.disposition ==
                Role1MigrationTlsPrimitiveDisposition::Eof) {
            return Role1MigrationTlsCloseDisposition::Eof;
        }
        if (local.disposition !=
                Role1MigrationTlsPrimitiveDisposition::Progress ||
            local.transferred != 0) {
            return Role1MigrationTlsCloseDisposition::Failure;
        }
        local_close_notify_flushed_ = true;
    }
    const Role1MigrationTlsPrimitiveResult peer =
        primitive_.readPeerCloseNotify();
    if (peer.disposition ==
            Role1MigrationTlsPrimitiveDisposition::PeerCloseNotify) {
        return Role1MigrationTlsCloseDisposition::Complete;
    }
    if (peer.disposition ==
            Role1MigrationTlsPrimitiveDisposition::WantRead) {
        return Role1MigrationTlsCloseDisposition::WantRead;
    }
    if (peer.disposition ==
            Role1MigrationTlsPrimitiveDisposition::WantWrite) {
        return Role1MigrationTlsCloseDisposition::WantWrite;
    }
    if (peer.disposition ==
            Role1MigrationTlsPrimitiveDisposition::Eof) {
        return Role1MigrationTlsCloseDisposition::Eof;
    }
    return Role1MigrationTlsCloseDisposition::Failure;
}

void StrictRole1MigrationTlsIo::reset() {
    local_close_notify_flushed_ = false;
}

#if defined(ARDUINO_ARCH_ESP32)

bool ProductionRole1MigrationLanPlatformOps::beginForRunningRole1(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    Role1MigrationLanWriterBarrier &writer_barrier,
    Role1MigrationLanEntropyClock &entropy_clock
) {
    const esp_partition_t *running = esp_ota_get_running_partition();
    if (running == nullptr) return false;
    OtaPartitionIdentity ota0 = {};
    OtaPartitionIdentity ota1 = {};
    if (!canonicalOtaPartitionIdentity(OtaImageSlot::Ota0, ota0) ||
        !canonicalOtaPartitionIdentity(OtaImageSlot::Ota1, ota1)) {
        return false;
    }
    OtaImageSlot inactive = OtaImageSlot::Ota0;
    if (running->address == ota0.address && running->size == ota0.size) {
        inactive = OtaImageSlot::Ota1;
    } else if (running->address == ota1.address &&
               running->size == ota1.size) {
        inactive = OtaImageSlot::Ota0;
    } else {
        return false;
    }
    return begin(state, atomic_store, blob_store, inactive,
                 writer_barrier, entropy_clock);
}

bool ProductionRole1MigrationLanPlatformOps::revalidateAndFreeze(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id
) {
    return beginAuthenticatedWriterFreeze(binding, operation_id);
}

bool ProductionRole1MigrationLanPlatformOps::revalidateFrozen(
    const core::RequestId &operation_id
) {
    return revalidateAuthenticatedWriterFreeze(operation_id);
}

bool ProductionRole1MigrationLanPlatformOps::observeFrozenLocalHealth(
    const core::RequestId &operation_id,
    OtaLocalHealth &health
) {
    if (!revalidateAuthenticatedWriterFreeze(operation_id)) return false;
    return writer_barrier_->observeFrozenLocalHealth(operation_id, health);
}

void ProductionRole1MigrationLanPlatformOps::releaseFrozen(
    const core::RequestId &operation_id,
    Role1NormalWriterDisposition disposition
) {
    finishAuthenticatedWriterFreeze(
        operation_id,
        disposition == Role1NormalWriterDisposition::KeepFrozen);
}

EspRole1MigrationTlsIo::EspRole1MigrationTlsIo()
    : tls_(nullptr), strict_(*this) {}

void EspRole1MigrationTlsIo::bind(esp_tls_t *tls) {
    tls_ = tls;
    strict_.reset();
}

void EspRole1MigrationTlsIo::clear() {
    tls_ = nullptr;
    strict_.reset();
}

Role1MigrationTlsPrimitiveResult EspRole1MigrationTlsIo::writeOnce(
    const uint8_t *bytes,
    size_t length
) {
    if (tls_ == nullptr || bytes == nullptr || length == 0) {
        return {Role1MigrationTlsPrimitiveDisposition::Failure, -1};
    }
    const ssize_t result = esp_tls_conn_write(tls_, bytes, length);
    if (result > 0) {
        return {Role1MigrationTlsPrimitiveDisposition::Progress,
                static_cast<int64_t>(result)};
    }
    if (result == 0) {
        return {Role1MigrationTlsPrimitiveDisposition::Eof, 0};
    }
    if (result == ESP_TLS_ERR_SSL_WANT_READ) {
        return {Role1MigrationTlsPrimitiveDisposition::WantRead, 0};
    }
    if (result == ESP_TLS_ERR_SSL_WANT_WRITE ||
        (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return {Role1MigrationTlsPrimitiveDisposition::WantWrite, 0};
    }
    return {Role1MigrationTlsPrimitiveDisposition::Failure, -1};
}

Role1MigrationTlsPrimitiveResult
EspRole1MigrationTlsIo::flushLocalCloseNotify() {
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS)
    if (tls_ == nullptr) {
        return {Role1MigrationTlsPrimitiveDisposition::Failure, -1};
    }
    void *raw = esp_mbedtls_get_ssl_context(tls_);
    if (raw == nullptr) {
        return {Role1MigrationTlsPrimitiveDisposition::Failure, -1};
    }
    const int result = mbedtls_ssl_close_notify(
        static_cast<mbedtls_ssl_context *>(raw));
    if (result == 0) {
        return {Role1MigrationTlsPrimitiveDisposition::Progress, 0};
    }
    if (result == MBEDTLS_ERR_SSL_WANT_READ) {
        return {Role1MigrationTlsPrimitiveDisposition::WantRead, 0};
    }
    if (result == MBEDTLS_ERR_SSL_WANT_WRITE) {
        return {Role1MigrationTlsPrimitiveDisposition::WantWrite, 0};
    }
#endif
    return {Role1MigrationTlsPrimitiveDisposition::Failure, -1};
}

Role1MigrationTlsPrimitiveResult
EspRole1MigrationTlsIo::readPeerCloseNotify() {
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS)
    if (tls_ == nullptr) {
        return {Role1MigrationTlsPrimitiveDisposition::Failure, -1};
    }
    void *raw = esp_mbedtls_get_ssl_context(tls_);
    if (raw == nullptr) {
        return {Role1MigrationTlsPrimitiveDisposition::Failure, -1};
    }
    uint8_t byte = 0;
    const int result = mbedtls_ssl_read(
        static_cast<mbedtls_ssl_context *>(raw), &byte, 1);
    CryptoProvider::secureZero(&byte, sizeof(byte));
    if (result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        return {Role1MigrationTlsPrimitiveDisposition::PeerCloseNotify, 0};
    }
    if (result == MBEDTLS_ERR_SSL_WANT_READ) {
        return {Role1MigrationTlsPrimitiveDisposition::WantRead, 0};
    }
    if (result == MBEDTLS_ERR_SSL_WANT_WRITE) {
        return {Role1MigrationTlsPrimitiveDisposition::WantWrite, 0};
    }
    if (result == 0) {
        // Bare TCP EOF is not authenticated reciprocal TLS closure.
        return {Role1MigrationTlsPrimitiveDisposition::Eof, 0};
    }
#endif
    return {Role1MigrationTlsPrimitiveDisposition::Failure, -1};
}

Role1MigrationTlsWriteResult
EspRole1MigrationTlsIo::writeRole1MigrationWireBytes(
    const uint8_t *bytes,
    size_t length
) {
    return strict_.writeRole1MigrationWireBytes(bytes, length);
}

Role1MigrationTlsCloseDisposition
EspRole1MigrationTlsIo::continueRole1MigrationReciprocalClose() {
    return strict_.continueRole1MigrationReciprocalClose();
}

#endif // ARDUINO_ARCH_ESP32

} // namespace production
} // namespace rangelink

#endif
