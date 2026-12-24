#include "rangelink_production/platform_role1_cutover_parking_adapter.h"

#if defined(ARDUINO_ARCH_ESP32) && \
    defined(RANGELINK_OTA_IMAGE_ROLE) && RANGELINK_OTA_IMAGE_ROLE == 1

#include <esp_efuse.h>
#include <esp_heap_caps.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <new>
#include <nvs.h>
#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/ota_journal.h"
#include "rangelink_production/platform_ota.h"
#include "rangelink_production/platform_role1_migration_boot_reconciler.h"
#include "rangelink_production/platform_role1_migration_journal.h"
#include "rangelink_production/platform_security.h"
#include "rangelink_production/role1_cutover_boot_readback.h"
#include "rangelink_production/role1_cutover_parking_request_store.h"
#include "rangelink_production/role1_cutover_parking_resources.h"
#include "rangelink_production/state_capsule_v5.h"

namespace rangelink {
namespace production {
namespace {

constexpr char kProtectedPartitionLabel[] = "rangelink";
constexpr char kCutoverNamespace[] = "cutover";
constexpr char kCutoverSlotNames[2][8] = {"req_a", "req_b"};
constexpr size_t kCutoverInternalObjectAlignment = 8U;

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, length);
}

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

void *allocateCutoverInternal(void *, size_t bytes) {
    return heap_caps_aligned_alloc(
        kCutoverInternalObjectAlignment, bytes,
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

void scrubCutoverInternal(void *, void *memory, size_t bytes) {
    if (memory != nullptr && bytes != 0U) {
        CryptoProvider::secureZero(memory, bytes);
    }
}

void releaseCutoverInternal(void *, void *memory) {
    if (memory != nullptr) heap_caps_free(memory);
}

const Role1CutoverParkingResourceOwner::Operations
    kCutoverInternalResourceOperations = {
        nullptr,
        &allocateCutoverInternal,
        &scrubCutoverInternal,
        &releaseCutoverInternal,
    };

bool requestIdEqual(
    const core::RequestId &left,
    const core::RequestId &right
) {
    return core::fixedBytesEqual(left, right);
}

bool migrationPartition(
    const MigrationRescueIdentity &identity,
    OtaPartitionIdentity &partition,
    OtaPartition &manifest_partition
) {
    partition = {};
    manifest_partition = OtaPartition::Ota0;
    if (identity.partition_type != kMigrationAppPartitionType ||
        identity.partition_size != kMigrationOperationalPartitionBytes) {
        return false;
    }
    if (identity.partition_subtype == kMigrationOta0PartitionSubtype &&
        identity.partition_address == kMigrationOta0PartitionAddress) {
        partition.slot = OtaImageSlot::Ota0;
        manifest_partition = OtaPartition::Ota0;
    } else if (
        identity.partition_subtype == kMigrationOta1PartitionSubtype &&
        identity.partition_address == kMigrationOta1PartitionAddress) {
        partition.slot = OtaImageSlot::Ota1;
        manifest_partition = OtaPartition::Ota1;
    } else {
        return false;
    }
    partition.address = identity.partition_address;
    partition.size = identity.partition_size;
    return isCanonicalOtaPartition(partition);
}

bool partitionMatches(
    const esp_partition_t *physical,
    const OtaPartitionIdentity &expected
) {
    if (physical == nullptr || physical->type != ESP_PARTITION_TYPE_APP ||
        physical->address != expected.address ||
        physical->size != expected.size) {
        return false;
    }
    return (expected.slot == OtaImageSlot::Ota0 &&
            physical->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0) ||
        (expected.slot == OtaImageSlot::Ota1 &&
         physical->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_1);
}

const esp_partition_t *physicalPartition(
    const OtaPartitionIdentity &identity
) {
    const esp_partition_subtype_t subtype =
        identity.slot == OtaImageSlot::Ota0
        ? ESP_PARTITION_SUBTYPE_APP_OTA_0
        : ESP_PARTITION_SUBTYPE_APP_OTA_1;
    const esp_partition_t *const partition = esp_partition_find_first(
        ESP_PARTITION_TYPE_APP, subtype, nullptr);
    return partitionMatches(partition, identity) ? partition : nullptr;
}

bool envelopeEqual(
    const LanEnvelope &left,
    const LanEnvelope &right
) {
    return left.protocol_major == right.protocol_major &&
        left.protocol_minor == right.protocol_minor &&
        left.type == right.type &&
        requestIdEqual(left.message_id, right.message_id) &&
        left.has_correlation_id == right.has_correlation_id &&
        (!left.has_correlation_id ||
         requestIdEqual(left.correlation_id, right.correlation_id)) &&
        core::fixedBytesEqual(left.board_id, right.board_id) &&
        core::fixedBytesEqual(
            left.pairing_credential_id,
            right.pairing_credential_id) &&
        left.key_id == right.key_id && left.epoch == right.epoch &&
        left.sequence == right.sequence &&
        core::fixedBytesEqual(left.session_nonce, right.session_nonce) &&
        left.sent_at_ms == right.sent_at_ms &&
        left.expires_at_ms == right.expires_at_ms &&
        left.payload.length == right.payload.length &&
        left.payload.data != nullptr && right.payload.data != nullptr &&
        bytesEqual(left.payload.data, right.payload.data,
                   left.payload.length);
}

bool campaignAndStateExact(
    const Role1CutoverParkingRequestRecord &request,
    const Role1MigrationTransportRecord &transport,
    const Role1MigrationTransportBootDecision &decision,
    const PersistentState &state
) {
    const Role1MigrationTransportCampaignBinding &campaign =
        transport.campaign;
    return transport.stage == Role1MigrationTransportStage::Consumed &&
        decision.mode ==
            Role1MigrationTransportBootMode::StickyPostMerge &&
        request.generation == 1U &&
        request.board_epoch == campaign.board_epoch &&
        request.board_epoch == state.board_epoch &&
        core::fixedBytesEqual(request.board_id, campaign.board_id) &&
        core::fixedBytesEqual(
            request.board_id, state.provisioning.board_id) &&
        core::fixedBytesEqual(
            request.pairing_credential_id,
            campaign.pairing_credential_id) &&
        core::fixedBytesEqual(
            request.pairing_credential_id,
            state.pairing.credential_id) &&
        request.credential_key_id == campaign.credential_key_id &&
        request.credential_key_id == state.pairing.key_id &&
        request.credential_generation ==
            campaign.credential_generation &&
        request.credential_generation ==
            state.pairing.credential_generation &&
        request.credential_epoch == campaign.credential_epoch &&
        request.credential_epoch == state.pairing.epoch &&
        requestIdEqual(
            request.campaign_operation_id,
            campaign.root_campaign_operation_id) &&
        state.storage_generation >= campaign.frozen_v4_generation &&
        state.storage_generation >= transport.merged_v4_generation &&
        state.pairing.next_receive_sequence >=
            transport.merged_rx_next_sequence &&
        state.pairing.next_transmit_sequence >=
            transport.merged_tx_next_sequence;
}

Role1CutoverParkingIngressStatus mapRequestStatus(
    Role1CutoverParkingRequestStatus status
) {
    switch (status) {
        case Role1CutoverParkingRequestStatus::Ok:
            return Role1CutoverParkingIngressStatus::Staged;
        case Role1CutoverParkingRequestStatus::AlreadyStaged:
            return Role1CutoverParkingIngressStatus::AlreadyStaged;
        case Role1CutoverParkingRequestStatus::ResourceLimit:
            return Role1CutoverParkingIngressStatus::ResourceLimit;
        case Role1CutoverParkingRequestStatus::Quarantined:
        case Role1CutoverParkingRequestStatus::DivergentSlots:
            return Role1CutoverParkingIngressStatus::Quarantined;
        case Role1CutoverParkingRequestStatus::IoFailure:
        case Role1CutoverParkingRequestStatus::ReadbackFailure:
        case Role1CutoverParkingRequestStatus::HashFailure:
            return Role1CutoverParkingIngressStatus::StorageFailure;
        default:
            return Role1CutoverParkingIngressStatus::Rejected;
    }
}

Role1CutoverParkingEvidenceStatus mapAuthorityEvidence(
    MigrationAuthorityStatus status
) {
    if (status == MigrationAuthorityStatus::Ok) {
        return Role1CutoverParkingEvidenceStatus::Ok;
    }
    if (status == MigrationAuthorityStatus::Quarantined ||
        status == MigrationAuthorityStatus::DivergentSlots) {
        return Role1CutoverParkingEvidenceStatus::Quarantined;
    }
    if (status == MigrationAuthorityStatus::IoFailure ||
        status == MigrationAuthorityStatus::ReadbackFailure ||
        status == MigrationAuthorityStatus::HashFailure) {
        return Role1CutoverParkingEvidenceStatus::StorageFailure;
    }
    return Role1CutoverParkingEvidenceStatus::InvalidState;
}

class EspRole1CutoverParkingRequestBackend final
    : public Role1CutoverParkingFreshCommitBackend {
public:
    EspRole1CutoverParkingRequestBackend()
        : handle_(0), ready_(false) {}

    ~EspRole1CutoverParkingRequestBackend() override { close(); }

    bool freshOpen() override {
        close();
        nvs_handle_t handle = 0;
        if (nvs_open_from_partition(
                kProtectedPartitionLabel, kCutoverNamespace,
                NVS_READWRITE, &handle) != ESP_OK || handle == 0) {
            if (handle != 0) nvs_close(handle);
            return false;
        }
        handle_ = static_cast<uint32_t>(handle);
        ready_ = true;
        return true;
    }

    void close() override {
        if (handle_ != 0) {
            nvs_close(static_cast<nvs_handle_t>(handle_));
        }
        handle_ = 0;
        ready_ = false;
    }

    bool ready() const override { return ready_ && handle_ != 0; }

    bool read(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (!ready() || slot > 1U || output == nullptr) return false;
        const nvs_handle_t handle = static_cast<nvs_handle_t>(handle_);
        size_t required = 0;
        esp_err_t status = nvs_get_blob(
            handle, kCutoverSlotNames[slot], nullptr, &required);
        if (status == ESP_ERR_NVS_NOT_FOUND) return true;
        if (status != ESP_OK || required > capacity) return false;
        status = nvs_get_blob(
            handle, kCutoverSlotNames[slot], output, &required);
        if (status != ESP_OK) return false;
        length = required;
        return true;
    }

    bool stage(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (!ready() || slot > 1U || input == nullptr ||
            length != kRole1CutoverParkingRequestEncodedBytes) {
            return false;
        }
        const nvs_handle_t handle = static_cast<nvs_handle_t>(handle_);
        return nvs_set_blob(
                   handle, kCutoverSlotNames[slot], input, length) ==
            ESP_OK;
    }

    bool commit() override {
        return ready() &&
            nvs_commit(static_cast<nvs_handle_t>(handle_)) == ESP_OK;
    }

private:
    uint32_t handle_;
    bool ready_;
};

} // namespace

Role1CutoverParkingRecoveryPermit::
Role1CutoverParkingRecoveryPermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      campaign_operation_id_{}, request_image_sha256_{} {}

Role1CutoverParkingRecoveryPermit::
~Role1CutoverParkingRecoveryPermit() { clear(); }

void Role1CutoverParkingRecoveryPermit::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool Role1CutoverParkingRecoveryPermit::valid() const {
    return valid_ && issuer_ != nullptr && issuer_serial_ != 0 &&
        !core::fixedBytesAreZero(campaign_operation_id_) &&
        bytesNonzero(request_image_sha256_,
                     sizeof(request_image_sha256_));
}

const core::RequestId &
Role1CutoverParkingRecoveryPermit::campaignOperationId() const {
    return campaign_operation_id_;
}

// Exact local evidence factory.  It reconstructs every context or receipt
// from protected media and physical partitions in the same synchronous call
// in which authority consumes the resulting one-shot proof.
class ProductionRole1CutoverParkingEvidenceSource final
    : public Role1CutoverParkingEvidenceSource,
      public MigrationEvidenceVerifier {
public:
    ProductionRole1CutoverParkingEvidenceSource(
        PersistentState &state,
        AtomicPersistentStore &state_store,
        EspProtectedNvsStore &protected_store,
        AtomicV5CapsuleStore &capsules,
        AtomicMigrationLifecycleLatch &lifecycle,
        AtomicPersistentStore::ScratchLease &scratch,
        const MigrationAuthorityRecord &initial_authority
    ) : state_(state), state_store_(state_store),
        protected_store_(protected_store), capsules_(capsules),
        lifecycle_(lifecycle), scratch_(scratch),
        current_authority_(initial_authority),
        current_authority_valid_(
            initial_authority.record_generation != 0U) {}

    ~ProductionRole1CutoverParkingEvidenceSource() override {
        CryptoProvider::secureZero(
            &current_authority_, sizeof(current_authority_));
    }

    Role1CutoverParkingEvidenceStatus issueVerifiedOperationalTarget(
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &metadata,
        const MigrationOperationalIntentRecord *existing_intent,
        const OtaManifestV2 &signed_manifest,
        const OtaReceiptLink &verified_maintenance_predecessor,
        VerifiedRole1OperationalTarget &target
    ) override {
        current_authority_valid_ = false;
        CryptoProvider::secureZero(
            &current_authority_, sizeof(current_authority_));
        OtaV2VerificationContext context = {};
        const StateCodecStatus loaded = state_store_.load(
            protected_store_, state_, scratch_);
        OtaPartitionIdentity partition = {};
        OtaPartition manifest_partition = OtaPartition::Ota0;
        const bool fresh = loaded == StateCodecStatus::Ok &&
            state_.storage_generation != 0 &&
            state_.board_epoch == authority.board_epoch &&
            core::fixedBytesEqual(
                state_.provisioning.board_id,
                core::FixedBytes<16>{}) == false &&
            bytesEqual(state_.provisioning.board_id.bytes,
                       authority.board_id, sizeof(authority.board_id)) &&
            state_.provisioning.board_identity_provisioned &&
            state_.provisioning.ota_key_provisioned &&
            state_.provisioning.installed_software_version ==
                authority.primary_image.software_version &&
            state_.provisioning.minimum_secure_version ==
                authority.secure_floor.source_image_secure_version &&
            migrationPartition(
                authority.primary_image, partition,
                manifest_partition);
        if (!fresh) {
            CryptoProvider::secureZero(&context, sizeof(context));
            return loaded == StateCodecStatus::Quarantined ||
                    loaded == StateCodecStatus::DivergentSlots
                ? Role1CutoverParkingEvidenceStatus::Quarantined
                : loaded == StateCodecStatus::IoFailure ||
                        loaded == StateCodecStatus::ReadbackFailure ||
                        loaded == StateCodecStatus::HashFailure
                    ? Role1CutoverParkingEvidenceStatus::StorageFailure
                    : Role1CutoverParkingEvidenceStatus::InvalidState;
        }
        memcpy(context.base.board_id.bytes, authority.board_id,
               sizeof(authority.board_id));
        memcpy(context.base.product_id.bytes, kRangeLinkOtaProductId,
               sizeof(context.base.product_id.bytes));
        memcpy(context.base.ota_public_key,
               state_.provisioning.ota_public_key,
               sizeof(context.base.ota_public_key));
        context.base.installed_software_version =
            state_.provisioning.installed_software_version;
        context.base.minimum_secure_version =
            state_.provisioning.minimum_secure_version;
        context.base.inactive_partition = manifest_partition;
        context.base.ota_key_provisioned = true;
        context.inactive_partition_address = partition.address;
        context.inactive_partition_size = partition.size;
        context.allowed_image_role_mask =
            otaImageRoleMask(OtaImageRole::V5Operational);
        context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
        context.required_journal_abi = kRangeLinkOtaJournalAbi;
        context.required_authority_abi =
            kRangeLinkMigrationAuthorityAbi;
        context.allowed_feature_mask = kV5Phase2FeatureMask;
        const bool verified = verifyAndSealOperationalTarget(
            authority, metadata, existing_intent, signed_manifest,
            context, verified_maintenance_predecessor, target);
        CryptoProvider::secureZero(&context, sizeof(context));
        if (!verified) {
            return Role1CutoverParkingEvidenceStatus::InvalidState;
        }
        current_authority_ = authority;
        current_authority_valid_ = true;
        return Role1CutoverParkingEvidenceStatus::Ok;
    }

    Role1CutoverParkingEvidenceStatus issueRuntimeAndCommitCapsule(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime,
        V5LoadedCapsuleEvidence &commit_capsule
    ) override {
        Role1CutoverParkingEvidenceStatus status =
            issueRuntime(authority, runtime);
        if (status != Role1CutoverParkingEvidenceStatus::Ok) return status;
        return issueFreshCapsule(commit_capsule);
    }

    Role1CutoverParkingEvidenceStatus issueRuntime(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime
    ) override {
        V5LoadedCapsuleEvidence capsule;
        Role1CutoverParkingEvidenceStatus status =
            issueFreshCapsule(capsule);
        if (status != Role1CutoverParkingEvidenceStatus::Ok) return status;
        return mapAuthorityEvidence(authority.verifyRuntimeEvidence(
            *this, capsule, scratch_.data(), scratch_.capacity(), runtime));
    }

    Role1CutoverParkingEvidenceStatus issueRuntimeAndLifecycle(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime,
        MigrationLifecycleAttestation &lifecycle
    ) override {
        Role1CutoverParkingEvidenceStatus status =
            issueRuntime(authority, runtime);
        if (status != Role1CutoverParkingEvidenceStatus::Ok) return status;
        return mapAuthorityEvidence(
            authority.issueLifecycleAttestation(lifecycle_, lifecycle));
    }

    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind receipt_kind,
        const MigrationAuthorityRecord &expected
    ) override {
        if ((purpose != MigrationEvidencePurpose::CurrentRescueImage &&
             purpose !=
                 MigrationEvidencePurpose::EnterRescueMaintenance) ||
            receipt_kind != MigrationReceiptKind::ParkedRescue ||
            static_cast<uint8_t>(expected.phase) <
                static_cast<uint8_t>(MigrationPhase::RescueVerified)) {
            return false;
        }
        OtaPartitionIdentity primary = {};
        OtaPartition ignored = OtaPartition::Ota0;
        PlatformParkedRescueImageEvidence image_evidence = {};
        if (!migrationPartition(expected.primary_image, primary, ignored) ||
            !platformBuildParkedRescueImageEvidence(
                expected.primary_image, expected.rescue, image_evidence) ||
            !partitionMatches(esp_ota_get_running_partition(), primary) ||
            !partitionMatches(esp_ota_get_boot_partition(), primary) ||
            esp_efuse_read_secure_version() !=
                expected.secure_floor.observed_hardware_secure_floor) {
            CryptoProvider::secureZero(&image_evidence,
                                       sizeof(image_evidence));
            return false;
        }
        CryptoProvider::secureZero(&image_evidence, sizeof(image_evidence));
        return true;
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &expected,
        OperationalInstallFreshness &freshness
    ) override {
        (void)expected;
        CryptoProvider::secureZero(&freshness, sizeof(freshness));
        return false;
    }

    bool attestAcceptedParkedRescueContinuation(
        const MigrationAuthorityRecord &expected,
        OtaTerminalReceipt &receipt
    ) override {
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        if (static_cast<uint8_t>(expected.phase) <
                static_cast<uint8_t>(MigrationPhase::RescueVerified)) {
            return false;
        }
        OtaPartitionIdentity primary = {};
        OtaPartition ignored_primary = OtaPartition::Ota0;
        OtaPartitionIdentity rescue = {};
        OtaPartition ignored_rescue = OtaPartition::Ota0;
        PlatformParkedRescueImageEvidence image_evidence = {};
        if (!migrationPartition(
                expected.primary_image, primary, ignored_primary) ||
            !migrationPartition(
                expected.rescue, rescue, ignored_rescue) ||
            !platformBuildParkedRescueImageEvidence(
                expected.primary_image, expected.rescue, image_evidence) ||
            !partitionMatches(esp_ota_get_running_partition(), primary) ||
            !partitionMatches(esp_ota_get_boot_partition(), primary) ||
            esp_efuse_read_secure_version() !=
                expected.secure_floor.observed_hardware_secure_floor ||
            state_store_.load(protected_store_, state_, scratch_) !=
                StateCodecStatus::Ok ||
            state_.board_epoch != expected.board_epoch ||
            !bytesEqual(state_.provisioning.board_id.bytes,
                        expected.board_id,
                        sizeof(expected.board_id)) ||
            state_.provisioning.ota_pending_confirmation) {
            CryptoProvider::secureZero(&image_evidence,
                                       sizeof(image_evidence));
            return false;
        }
        receipt.source.capability = image_evidence.primary_capability;
        receipt.target.capability = image_evidence.rescue_capability;
        CryptoProvider::secureZero(&image_evidence, sizeof(image_evidence));
        receipt.journal_generation = expected.ota_journal.generation;
        receipt.phase = OtaJournalPhase::RescueParked;
        receipt.transaction_kind = OtaTransactionKind::RescueValidation;
        memcpy(receipt.transaction_digest,
               expected.ota_journal.transaction_digest,
               sizeof(receipt.transaction_digest));
        memcpy(receipt.board_id, expected.board_id,
               sizeof(receipt.board_id));
        receipt.running_partition = primary;
        receipt.boot_partition = primary;
        receipt.hardware_secure_floor_observed = true;
        receipt.hardware_secure_floor =
            expected.secure_floor.observed_hardware_secure_floor;
        receipt.source.partition = primary;
        receipt.source.image_size = expected.primary_image.image_length;
        memcpy(receipt.source.image_digest,
               expected.primary_image.image_sha256,
               sizeof(receipt.source.image_digest));
        receipt.source.software_version =
            expected.primary_image.software_version;
        receipt.source.secure_version =
            expected.primary_image.secure_version;
        receipt.source.state = OtaTerminalImageState::Valid;
        receipt.target.partition = rescue;
        receipt.target.image_size = expected.rescue.image_length;
        memcpy(receipt.target.image_digest,
               expected.rescue.image_sha256,
               sizeof(receipt.target.image_digest));
        receipt.target.software_version =
            expected.rescue.software_version;
        receipt.target.secure_version = expected.rescue.secure_version;
        receipt.target.state = OtaTerminalImageState::Valid;
        receipt.protected_state = OtaObservedProtectedRootState::Loaded;
        receipt.board_identity_provisioned = true;
        receipt.persistent_state_generation =
            expected.source.storage_generation;
        memcpy(receipt.persistent_state_digest,
               expected.source.image_sha256,
               sizeof(receipt.persistent_state_digest));
        receipt.persistent_installed_software_version =
            expected.primary_image.software_version;
        receipt.persistent_minimum_secure_version =
            expected.secure_floor.source_image_secure_version;
        receipt.ota_pending_confirmation = false;
        receipt.ota_pending_partition = OtaImageSlot::Ota0;
        return true;
    }

private:
    Role1CutoverParkingEvidenceStatus issueFreshCapsule(
        V5LoadedCapsuleEvidence &evidence
    ) {
        if (!current_authority_valid_ || !scratch_.valid()) {
            return Role1CutoverParkingEvidenceStatus::Unavailable;
        }
        V5CapsuleMetadata metadata = {};
        const V5CapsuleStatus loaded = capsules_.loadReferenced(
            protected_store_, current_authority_.capsule,
            scratch_.data(), scratch_.capacity(), state_, metadata);
        CryptoProvider::secureZero(&metadata, sizeof(metadata));
        if (loaded != V5CapsuleStatus::Ok) {
            return loaded == V5CapsuleStatus::Quarantined ||
                    capsules_.quarantined()
                ? Role1CutoverParkingEvidenceStatus::Quarantined
                : loaded == V5CapsuleStatus::IoFailure ||
                        loaded == V5CapsuleStatus::ReadbackFailure ||
                        loaded == V5CapsuleStatus::HashFailure
                    ? Role1CutoverParkingEvidenceStatus::StorageFailure
                    : Role1CutoverParkingEvidenceStatus::InvalidState;
        }
        const V5CapsuleStatus issued = capsules_.issueLoadedEvidence(
            protected_store_, scratch_.data(), scratch_.capacity(),
            evidence);
        if (issued == V5CapsuleStatus::Ok) {
            return Role1CutoverParkingEvidenceStatus::Ok;
        }
        return issued == V5CapsuleStatus::Quarantined ||
                capsules_.quarantined()
            ? Role1CutoverParkingEvidenceStatus::Quarantined
            : issued == V5CapsuleStatus::IoFailure ||
                    issued == V5CapsuleStatus::ReadbackFailure ||
                    issued == V5CapsuleStatus::HashFailure
                ? Role1CutoverParkingEvidenceStatus::StorageFailure
                : Role1CutoverParkingEvidenceStatus::InvalidState;
    }

    PersistentState &state_;
    AtomicPersistentStore &state_store_;
    EspProtectedNvsStore &protected_store_;
    AtomicV5CapsuleStore &capsules_;
    AtomicMigrationLifecycleLatch &lifecycle_;
    AtomicPersistentStore::ScratchLease &scratch_;
    MigrationAuthorityRecord current_authority_;
    bool current_authority_valid_;
};

namespace {

struct EspRole1RescueMaintenanceBootSelectionWorkingSet final {
    MigrationAuthorityRecord authority;
    MigrationAuthorityMetadata metadata;
    OtaJournalRecord journal;

    EspRole1RescueMaintenanceBootSelectionWorkingSet()
        : authority{}, metadata{}, journal{} {}

    ~EspRole1RescueMaintenanceBootSelectionWorkingSet() { clear(); }

    void clear() {
        CryptoProvider::secureZero(&authority, sizeof(authority));
        CryptoProvider::secureZero(&metadata, sizeof(metadata));
        CryptoProvider::secureZero(&journal, sizeof(journal));
    }
};

class EspRole1RescueMaintenanceBootSelector final
    : public Role1RescueMaintenanceBootSelector {
public:
    EspRole1RescueMaintenanceBootSelector(
        AtomicMigrationAuthorityStore &authority_store,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        uint8_t *workspace,
        size_t workspace_capacity,
        EspRole1RescueMaintenanceBootSelectionWorkingSet &working
    ) : authority_store_(authority_store),
        authority_blobs_(authority_blobs),
        authority_journal_(authority_journal), ota_journal_(ota_journal),
        ota_blobs_(ota_blobs), workspace_(workspace),
        workspace_capacity_(workspace_capacity), working_(working) {}

protected:
    Role1RescueMaintenanceBootSelectionStatus applySelection(
        const Role1RescueMaintenanceBootSelection &selection
    ) override {
        working_.clear();
        MigrationAuthorityRecord &fresh_authority = working_.authority;
        MigrationAuthorityMetadata &fresh_metadata = working_.metadata;
        OtaJournalRecord &fresh_journal = working_.journal;
        const MigrationAuthorityStatus authority_status =
            authority_store_.load(
                authority_blobs_, authority_journal_, workspace_,
                workspace_capacity_, fresh_authority, fresh_metadata);
        const OtaJournalStatus journal_status = ota_journal_.load(
            ota_blobs_, fresh_journal);
        OtaPartitionIdentity rescue = {};
        OtaPartition ignored_rescue = OtaPartition::Ota0;
        OtaPartitionIdentity primary = {};
        OtaPartition ignored_primary = OtaPartition::Ota0;
        const bool recovering_boot_selected =
            selection.authorized_journal_phase ==
                OtaJournalPhase::BootSelected;
        const bool exact = authority_status == MigrationAuthorityStatus::Ok &&
            journal_status == OtaJournalStatus::Ok &&
            !authority_store_.quarantined() &&
            !ota_journal_.quarantined() && recovering_boot_selected &&
            fresh_authority.phase == MigrationPhase::CutoverArmed &&
            selection.authority_record_generation ==
                fresh_authority.record_generation &&
            bytesEqual(selection.authority_image_sha256,
                       fresh_metadata.image_sha256,
                       sizeof(fresh_metadata.image_sha256)) &&
            selection.board_epoch == fresh_authority.board_epoch &&
            bytesEqual(selection.board_id, fresh_authority.board_id,
            sizeof(fresh_authority.board_id)) &&
            fresh_journal.phase == OtaJournalPhase::BootSelected &&
            fresh_journal.generation ==
                selection.ota_journal_generation &&
            fresh_journal.transaction.kind ==
                OtaTransactionKind::EnterParkedRescueForMaintenance &&
            bytesEqual(fresh_journal.transaction.board_id,
                       fresh_authority.board_id,
                       sizeof(fresh_authority.board_id)) &&
            bytesEqual(fresh_journal.transaction.transaction_digest,
                       selection.ota_transaction_digest,
                       sizeof(selection.ota_transaction_digest)) &&
            fresh_journal.transaction.predecessor_receipt.
                    journal_generation ==
                fresh_authority.ota_journal.generation &&
            fresh_journal.transaction.predecessor_receipt.phase ==
                OtaJournalPhase::RescueParked &&
            fresh_journal.transaction.predecessor_receipt.
                    transaction_kind ==
                OtaTransactionKind::RescueValidation &&
            bytesEqual(fresh_journal.transaction.predecessor_receipt.
                           transaction_digest,
                       fresh_authority.ota_journal.transaction_digest,
                       sizeof(fresh_authority.ota_journal.
                                  transaction_digest)) &&
            migrationPartition(
                fresh_authority.rescue, rescue, ignored_rescue) &&
            migrationPartition(
                fresh_authority.primary_image, primary, ignored_primary) &&
            otaPartitionIdentityEqual(
                fresh_journal.transaction.source_partition, primary) &&
            otaPartitionIdentityEqual(
                fresh_journal.transaction.target_partition, rescue) &&
            selection.rescue_partition.slot == rescue.slot &&
            selection.rescue_partition.address == rescue.address &&
            selection.rescue_partition.size == rescue.size &&
            selection.rescue_image_length ==
                fresh_authority.rescue.image_length &&
            bytesEqual(selection.rescue_image_sha256,
                       fresh_authority.rescue.image_sha256,
                       sizeof(fresh_authority.rescue.image_sha256)) &&
            selection.maintenance_intent_generation ==
                fresh_authority.maintenance_intent.generation &&
            bytesEqual(selection.maintenance_intent_digest,
                       fresh_authority.maintenance_intent.transaction_digest,
                       sizeof(fresh_authority.maintenance_intent.
                                  transaction_digest)) &&
            partitionMatches(esp_ota_get_running_partition(), primary);
        if (!exact) {
            CryptoProvider::secureZero(
                &fresh_authority, sizeof(fresh_authority));
            CryptoProvider::secureZero(
                &fresh_metadata, sizeof(fresh_metadata));
            CryptoProvider::secureZero(
                &fresh_journal, sizeof(fresh_journal));
            return Role1RescueMaintenanceBootSelectionStatus::
                UnsafePlatformState;
        }
        const esp_partition_t *const target = physicalPartition(rescue);
        const esp_partition_t *const boot = esp_ota_get_boot_partition();
        const bool running_primary = partitionMatches(
            esp_ota_get_running_partition(), primary);
        const bool boot_primary = partitionMatches(boot, primary);
        const bool boot_rescue = partitionMatches(boot, rescue);
        const bool preselection_valid = boot_primary &&
            platformMigrationRescueImageMatchesState(
                fresh_authority.rescue, OtaPlatformImageState::Valid);
        const bool preselection_new = boot_rescue &&
            platformMigrationRescueImageMatchesState(
                fresh_authority.rescue, OtaPlatformImageState::New);
        const Role1CutoverBootPreselectionDecision preselection =
            decideRole1CutoverBootPreselection(
                running_primary, boot_primary, boot_rescue,
                preselection_valid, preselection_new);
        if (target == nullptr || boot == nullptr ||
            preselection == Role1CutoverBootPreselectionDecision::Unsafe) {
            CryptoProvider::secureZero(
                &fresh_authority, sizeof(fresh_authority));
            CryptoProvider::secureZero(
                &fresh_metadata, sizeof(fresh_metadata));
            CryptoProvider::secureZero(
                &fresh_journal, sizeof(fresh_journal));
            return Role1RescueMaintenanceBootSelectionStatus::
                UnsafePlatformState;
        }
        if (preselection ==
                Role1CutoverBootPreselectionDecision::AlreadySelected) {
            CryptoProvider::secureZero(
                &fresh_authority, sizeof(fresh_authority));
            CryptoProvider::secureZero(
                &fresh_metadata, sizeof(fresh_metadata));
            CryptoProvider::secureZero(
                &fresh_journal, sizeof(fresh_journal));
            return Role1RescueMaintenanceBootSelectionStatus::AlreadySelected;
        }
        const bool call_succeeded =
            esp_ota_set_boot_partition(target) == ESP_OK;
        const esp_partition_t *const post_running =
            esp_ota_get_running_partition();
        const esp_partition_t *const post_boot = esp_ota_get_boot_partition();
        const bool post_running_primary =
            partitionMatches(post_running, primary);
        const bool post_boot_primary = partitionMatches(post_boot, primary);
        const bool post_boot_rescue = partitionMatches(post_boot, rescue);
        const bool post_valid = post_boot_primary &&
            platformMigrationRescueImageMatchesState(
                fresh_authority.rescue, OtaPlatformImageState::Valid);
        const bool post_new = post_boot_rescue &&
            platformMigrationRescueImageMatchesState(
                fresh_authority.rescue, OtaPlatformImageState::New);
        const Role1CutoverBootApplyDecision applied =
            decideRole1CutoverBootApplyReadback(
                call_succeeded, post_running_primary, post_boot_primary,
                post_boot_rescue, post_valid, post_new);
        CryptoProvider::secureZero(
            &fresh_authority, sizeof(fresh_authority));
        CryptoProvider::secureZero(
            &fresh_metadata, sizeof(fresh_metadata));
        CryptoProvider::secureZero(&fresh_journal, sizeof(fresh_journal));
        if (applied == Role1CutoverBootApplyDecision::Applied) {
            return Role1RescueMaintenanceBootSelectionStatus::Selected;
        }
        if (applied == Role1CutoverBootApplyDecision::RetryableFailure) {
            return Role1RescueMaintenanceBootSelectionStatus::PlatformFailure;
        }
        return Role1RescueMaintenanceBootSelectionStatus::
            UnsafePlatformState;
    }

private:
    AtomicMigrationAuthorityStore &authority_store_;
    MigrationAuthorityBlobStore &authority_blobs_;
    MigrationAuthorityCommitJournal &authority_journal_;
    AtomicOtaJournalStore &ota_journal_;
    OtaJournalBlobStore &ota_blobs_;
    uint8_t *workspace_;
    size_t workspace_capacity_;
    EspRole1RescueMaintenanceBootSelectionWorkingSet &working_;
};

} // namespace

namespace {

// One INTERNAL-heap-owned working set is borrowed by begin, authenticated
// ingress, or one offline advance.  No caller can overlap those operations,
// and every borrow destroys reference-bearing views before scrubbing all
// value-bearing request/manifest/journal storage.
struct Role1CutoverParkingAdapterWorkingSet final {
    bool active;
    LanEnvelope envelope;
    LanMigrationCutoverRequest parsed_request;
    Role1MigrationTransportRecord transport;
    Role1MigrationTransportBootDecision transport_decision;
    Role1CutoverParkingRequestRecord candidate;
    Role1CutoverParkingRequestRecord stored;
    Role1CutoverParkingRequestRecord recovered;
    Role1CutoverParkingRequestRecord fresh_request;
    MigrationAuthorityRecord authority_record;
    MigrationAuthorityMetadata authority_metadata;
    OtaManifestV2 manifest;
    Role1CutoverParkingAuthenticatedRequest authenticated_request;
    OtaJournalRecord ota_record;
    Role1MigrationTransportRecord orchestrator_transport;
    Role1CutoverParkingWorkspace core;
    Role1MigrationBootWorkingSet migration_boot_working;
    EspRole1RescueMaintenanceBootSelectionWorkingSet boot_selection_working;
    alignas(ProductionRole1CutoverParkingEvidenceSource)
        uint8_t evidence_storage[
            sizeof(ProductionRole1CutoverParkingEvidenceSource)];
    alignas(ProductionRole1MigrationConsumedLiveRootVerifier)
        uint8_t live_roots_storage[
            sizeof(ProductionRole1MigrationConsumedLiveRootVerifier)];
    alignas(EspRole1RescueMaintenanceBootSelector)
        uint8_t selector_storage[
            sizeof(EspRole1RescueMaintenanceBootSelector)];
    alignas(Role1CutoverParkingOrchestrator)
        uint8_t orchestrator_storage[
            sizeof(Role1CutoverParkingOrchestrator)];
    ProductionRole1CutoverParkingEvidenceSource *evidence;
    ProductionRole1MigrationConsumedLiveRootVerifier *live_roots;
    EspRole1RescueMaintenanceBootSelector *selector;
    Role1CutoverParkingOrchestrator *orchestrator;

    Role1CutoverParkingAdapterWorkingSet()
        : active(false), envelope{}, parsed_request{}, transport{},
          transport_decision{}, candidate{}, stored{}, recovered{},
          fresh_request{}, authority_record{}, authority_metadata{},
          manifest{}, authenticated_request{}, ota_record{},
          orchestrator_transport{}, core{}, migration_boot_working{},
          boot_selection_working{},
          evidence_storage{},
          live_roots_storage{}, selector_storage{}, orchestrator_storage{},
          evidence(nullptr), live_roots(nullptr), selector(nullptr),
          orchestrator(nullptr) {}

    ~Role1CutoverParkingAdapterWorkingSet() {
        destroyViews();
        scrubValues();
        active = false;
    }

    bool acquire() {
        if (active) return false;
        destroyViews();
        scrubValues();
        active = true;
        return true;
    }

    void release() {
        if (!active) return;
        destroyViews();
        scrubValues();
        active = false;
    }

    void destroyViews() {
        if (orchestrator != nullptr) {
            orchestrator->~Role1CutoverParkingOrchestrator();
            orchestrator = nullptr;
        }
        if (selector != nullptr) {
            selector->~EspRole1RescueMaintenanceBootSelector();
            selector = nullptr;
        }
        if (live_roots != nullptr) {
            live_roots->~ProductionRole1MigrationConsumedLiveRootVerifier();
            live_roots = nullptr;
        }
        if (evidence != nullptr) {
            evidence->~ProductionRole1CutoverParkingEvidenceSource();
            evidence = nullptr;
        }
        CryptoProvider::secureZero(
            evidence_storage, sizeof(evidence_storage));
        CryptoProvider::secureZero(
            live_roots_storage, sizeof(live_roots_storage));
        CryptoProvider::secureZero(
            selector_storage, sizeof(selector_storage));
        CryptoProvider::secureZero(
            orchestrator_storage, sizeof(orchestrator_storage));
    }

    void scrubValues() {
        CryptoProvider::secureZero(&envelope, sizeof(envelope));
        CryptoProvider::secureZero(
            &parsed_request, sizeof(parsed_request));
        CryptoProvider::secureZero(&transport, sizeof(transport));
        CryptoProvider::secureZero(
            &transport_decision, sizeof(transport_decision));
        CryptoProvider::secureZero(&candidate, sizeof(candidate));
        CryptoProvider::secureZero(&stored, sizeof(stored));
        CryptoProvider::secureZero(&recovered, sizeof(recovered));
        CryptoProvider::secureZero(&fresh_request, sizeof(fresh_request));
        CryptoProvider::secureZero(
            &authority_record, sizeof(authority_record));
        CryptoProvider::secureZero(
            &authority_metadata, sizeof(authority_metadata));
        CryptoProvider::secureZero(&manifest, sizeof(manifest));
        CryptoProvider::secureZero(
            &authenticated_request, sizeof(authenticated_request));
        CryptoProvider::secureZero(&ota_record, sizeof(ota_record));
        CryptoProvider::secureZero(
            &orchestrator_transport, sizeof(orchestrator_transport));
        boot_selection_working.clear();
    }
};

// 19,840 -> 23,928, measured on the Xtensa production build. Reachable stack
// frames that the production stack budget rejected moved their large locals
// into lifetime-fixed members inside this working set:
//   * Role1CutoverParkingWorkspace gained the transport-record comparison
//     scratch pair (2 x 768 B) that made transportRecordsEqual a 1,568-byte
//     frame.
//   * TrustedRole1MigrationPlanCoordinator gained the staged authority record,
//     operational target and intent evidence that made stageAndArmCutover a
//     2,480-byte frame.
//   * AtomicRole1CompatibilityCheckpointStore gained the second decoded slot
//     that made load() a 2,864-byte frame.
//   * TrustedRole1MigrationPlanCoordinator gained the rescue-validation
//     checkpoint record and metadata that made beginOrResumeRescueValidation a
//     1,472-byte frame.
//   * ProductionRole1MigrationLocalContinuation gained the publication boot
//     observation, image contract and terminal receipt that made
//     runOwnerPublication a 2,048-byte frame, plus the shadow authority record
//     that made synchronizeShadow a 1,296-byte frame.
//   * LanMigrationCutoverRequest retained the parser-captured exact-wire
//     controllerProof slice so the HMAC transcript cannot be reconstructed or
//     re-encoded after parsing.
// The net effect trades post-boot INTERNAL allocation for removing worst-case
// stack depth from the loop task; the exact byte count is pinned here and in
// scripts/tests/test_role1_cutover_parking_adapter_memory.py, and is measured
// on the Xtensa production build rather than assumed.
        static_assert(sizeof(Role1CutoverParkingAdapterWorkingSet) == 23928U,
              "Role1 cutover post-boot INTERNAL allocation contract drifted");
static_assert(alignof(Role1CutoverParkingAdapterWorkingSet) == 8U,
              "Role1 cutover working-set alignment contract drifted");
static_assert(
    alignof(Role1CutoverParkingAdapterWorkingSet) ==
        kCutoverInternalObjectAlignment,
    "cutover resource allocator alignment is insufficient");

class ScopedRole1CutoverParkingAdapterWork final {
public:
    explicit ScopedRole1CutoverParkingAdapterWork(
        Role1CutoverParkingAdapterWorkingSet &working
    ) : working_(working), entered_(working_.acquire()) {}
    ~ScopedRole1CutoverParkingAdapterWork() {
        if (entered_) working_.release();
    }
    bool entered() const { return entered_; }

private:
    Role1CutoverParkingAdapterWorkingSet &working_;
    bool entered_;
};

} // namespace

namespace {

bool constructCutoverParkingWorkingSet(
    void *, void *memory, size_t bytes
) {
    if (memory == nullptr ||
        bytes != sizeof(Role1CutoverParkingAdapterWorkingSet)) {
        return false;
    }
    new (memory) Role1CutoverParkingAdapterWorkingSet();
    return true;
}

void destroyCutoverParkingWorkingSet(
    void *, void *memory, size_t bytes
) {
    if (memory == nullptr ||
        bytes != sizeof(Role1CutoverParkingAdapterWorkingSet)) {
        return;
    }
    static_cast<Role1CutoverParkingAdapterWorkingSet *>(memory)->
        ~Role1CutoverParkingAdapterWorkingSet();
}

} // namespace

struct ProductionRole1CutoverParkingAdapter::Impl {
    struct HeavyRetentionGuard final {
        explicit HeavyRetentionGuard(
            Impl &owner_value, bool boundary_already_latched = false
        ) : owner(owner_value), retained(false),
            boundary_crossed(boundary_already_latched) {}
        ~HeavyRetentionGuard() {
            if (retained) return;
            if (boundary_crossed) {
                owner.releaseHeavyMemory();
            } else {
                owner.releaseWorkingMemory();
            }
        }
        void retain() { retained = true; }
        void markBoundaryCrossed() { boundary_crossed = true; }

        Impl &owner;
        bool retained;
        bool boundary_crossed;
    };

    PersistentState *state;
    AtomicPersistentStore *state_store;
    EspProtectedNvsStore *protected_store;
    AtomicOtaJournalStore *ota_journal_store;
    AtomicRole1MigrationTransportJournal *transport_journal;
    EspRole1MigrationTransportJournalBlobStore *transport_blobs;
    AtomicMigrationLifecycleLatch *lifecycle;
    AtomicMigrationAuthorityStore *authority;
    AtomicV5CapsuleStore *capsules;
    Role1CutoverParkingWriterBarrier *writer_barrier;
    EspRole1CutoverParkingRequestBackend request_backend;
    FreshCommitRole1CutoverParkingRequestBlobStore request_blobs;
    AtomicRole1CutoverParkingRequestStore request_store;
    AtomicMigrationOperationalIntentStore operational_intent;
    Role1CutoverParkingRequestRecord request;
    Role1CutoverParkingAdapterMemoryArena heavy_memory;
    uint64_t recovery_permit_serial;
    bool begun;
    bool pending;
    bool ack_written;
    bool advance_required;
    bool uncertain_restart;
    bool restart_requested;
    bool quarantined;

    Impl()
        : state(nullptr), state_store(nullptr), protected_store(nullptr),
          ota_journal_store(nullptr), transport_journal(nullptr),
          transport_blobs(nullptr), lifecycle(nullptr), authority(nullptr),
          capsules(nullptr), writer_barrier(nullptr), request_backend{},
          request_blobs(request_backend), request_store{},
          operational_intent{}, request{}, heavy_memory{},
          recovery_permit_serial(0), begun(false), pending(false),
          ack_written(false), advance_required(false),
          uncertain_restart(false), restart_requested(false),
          quarantined(false) {
        static_assert(sizeof(Impl) == 3856U,
                      "Role1 cutover lightweight owner contract drifted");
    }

    ~Impl() {
        request_blobs.end();
        CryptoProvider::secureZero(&request, sizeof(request));
        heavy_memory.clear();
    }

    bool reserveLegacyMemory() {
        return heavy_memory.reserveLegacy(
            kCutoverInternalResourceOperations,
            kLegacyPersistentV4EncodedBytes);
    }

    bool reserveHeavyMemory() {
        return heavy_memory.reserveWorking(
            kCutoverInternalResourceOperations,
            sizeof(Role1CutoverParkingAdapterWorkingSet),
            alignof(Role1CutoverParkingAdapterWorkingSet),
            nullptr,
            &constructCutoverParkingWorkingSet,
            &destroyCutoverParkingWorkingSet);
    }

    bool heavyMemoryReady() const {
        return heavy_memory.ready(
            sizeof(Role1CutoverParkingAdapterWorkingSet),
            kLegacyPersistentV4EncodedBytes);
    }

    Role1CutoverParkingAdapterWorkingSet *workingSet() {
        return heavyMemoryReady()
            ? static_cast<Role1CutoverParkingAdapterWorkingSet *>(
                  heavy_memory.workingData())
            : nullptr;
    }

    const Role1CutoverParkingAdapterWorkingSet *workingSet() const {
        return heavyMemoryReady()
            ? static_cast<const Role1CutoverParkingAdapterWorkingSet *>(
                  heavy_memory.workingData())
            : nullptr;
    }

    void releaseWorkingMemory() { heavy_memory.clearWorking(); }
    void releaseHeavyMemory() { heavy_memory.clear(); }

    bool bindRequestToFreshPhysicalRoots(
        AtomicPersistentStore::ScratchLease &scratch,
        const Role1CutoverParkingRequestRecord &candidate
    ) {
        Role1CutoverParkingAdapterWorkingSet *const working_value =
            workingSet();
        if (working_value == nullptr || !scratch.valid() || state == nullptr ||
            state_store == nullptr ||
            protected_store == nullptr || transport_journal == nullptr ||
            transport_blobs == nullptr) {
            return false;
        }
        Role1CutoverParkingAdapterWorkingSet &working = *working_value;
        const Role1MigrationTransportStatus transport_status =
            transport_journal->load(
                *transport_blobs, working.transport,
                working.transport_decision);
        const StateCodecStatus state_status = state_store->load(
            *protected_store, *state, scratch);
        const bool exact =
            transport_status == Role1MigrationTransportStatus::Ok &&
            state_status == StateCodecStatus::Ok &&
            campaignAndStateExact(
                candidate, working.transport,
                working.transport_decision, *state);
        if (transport_status ==
                Role1MigrationTransportStatus::Quarantined ||
            transport_journal->quarantined() ||
            state_status == StateCodecStatus::Quarantined ||
            state_status == StateCodecStatus::DivergentSlots ||
            state_store->quarantined()) {
            quarantined = true;
        }
        CryptoProvider::secureZero(
            &working.transport, sizeof(working.transport));
        CryptoProvider::secureZero(
            &working.transport_decision,
            sizeof(working.transport_decision));
        return exact;
    }

    Role1CutoverParkingIngressStatus preflightAuthenticatedRequest(
        AtomicPersistentStore::ScratchLease &scratch,
        const Role1CutoverParkingRequestRecord &candidate
    ) {
        Role1CutoverParkingAdapterWorkingSet *const working_value =
            workingSet();
        if (working_value == nullptr || !scratch.valid() ||
            protected_store == nullptr ||
            ota_journal_store == nullptr || lifecycle == nullptr ||
            authority == nullptr || capsules == nullptr || state == nullptr ||
            state_store == nullptr) {
            return Role1CutoverParkingIngressStatus::ResourceLimit;
        }
        Role1CutoverParkingAdapterWorkingSet &working = *working_value;
        const MigrationAuthorityStatus authority_status = authority->load(
            *protected_store, *protected_store, scratch.data(),
            scratch.capacity(), working.authority_record,
            working.authority_metadata);
        const bool decoded = decodeOtaManifestV2(
                candidate.signed_operational_manifest,
                sizeof(candidate.signed_operational_manifest),
                working.manifest) ==
                OtaStatus::Ok;
        Role1CutoverParkingStatus status =
            Role1CutoverParkingStatus::RequestRejected;
        if (authority_status == MigrationAuthorityStatus::Ok && decoded) {
            working.evidence = new (working.evidence_storage)
                ProductionRole1CutoverParkingEvidenceSource(
                *state, *state_store, *protected_store, *capsules,
                *lifecycle, scratch, working.authority_record);
            working.authenticated_request.campaign_operation_id =
                candidate.campaign_operation_id;
            working.authenticated_request.signed_operational_manifest =
                working.manifest;
            status = Role1CutoverParkingOrchestrator::
                preflightInitialRequest(
                    working.authenticated_request, *working.evidence,
                    working.core, *authority, *protected_store,
                    *protected_store, working.authority_record,
                    working.authority_metadata, *lifecycle,
                    *protected_store, *ota_journal_store,
                    *protected_store, working.ota_record,
                    scratch.data(), scratch.capacity());
            working.destroyViews();
        } else if (authority_status ==
                MigrationAuthorityStatus::Quarantined) {
            status = Role1CutoverParkingStatus::Quarantined;
        }
        CryptoProvider::secureZero(
            &working.authority_record, sizeof(working.authority_record));
        CryptoProvider::secureZero(
            &working.authority_metadata,
            sizeof(working.authority_metadata));
        CryptoProvider::secureZero(
            &working.ota_record, sizeof(working.ota_record));
        CryptoProvider::secureZero(
            &working.manifest, sizeof(working.manifest));
        CryptoProvider::secureZero(
            &working.authenticated_request,
            sizeof(working.authenticated_request));
        if (status == Role1CutoverParkingStatus::Quarantined) {
            quarantined = true;
            return Role1CutoverParkingIngressStatus::Quarantined;
        }
        if (status == Role1CutoverParkingStatus::InvalidArgument) {
            return Role1CutoverParkingIngressStatus::ResourceLimit;
        }
        if (status == Role1CutoverParkingStatus::AuthorityFailure ||
            status == Role1CutoverParkingStatus::JournalFailure ||
            status == Role1CutoverParkingStatus::LifecycleFailure) {
            return Role1CutoverParkingIngressStatus::StorageFailure;
        }
        return status == Role1CutoverParkingStatus::PreflightAccepted
            ? Role1CutoverParkingIngressStatus::Staged
            : Role1CutoverParkingIngressStatus::Rejected;
    }

    bool beginBase(
        PersistentState &state_value,
        AtomicPersistentStore &state_store_value,
        EspProtectedNvsStore &protected_store_value,
        AtomicOtaJournalStore &ota_journal_store_value,
        AtomicRole1MigrationTransportJournal &transport_journal_value,
        EspRole1MigrationTransportJournalBlobStore &transport_blobs_value,
        AtomicMigrationLifecycleLatch &lifecycle_value,
        AtomicMigrationAuthorityStore &authority_value,
        AtomicV5CapsuleStore &capsules_value,
        Role1CutoverParkingWriterBarrier &writer_barrier_value,
        AtomicPersistentStore::ScratchLease &boot_scratch,
        bool &recovered
    ) {
        recovered = false;
        if (begun || !boot_scratch.valid() ||
            !protected_store_value.ready() ||
            !state_store_value.loaded() ||
            !transport_blobs_value.ready() ||
            !request_blobs.begin()) {
            return false;
        }
        state = &state_value;
        state_store = &state_store_value;
        protected_store = &protected_store_value;
        ota_journal_store = &ota_journal_store_value;
        transport_journal = &transport_journal_value;
        transport_blobs = &transport_blobs_value;
        lifecycle = &lifecycle_value;
        authority = &authority_value;
        capsules = &capsules_value;
        writer_barrier = &writer_barrier_value;
        const Role1CutoverParkingRequestStatus loaded =
            request_store.load(request_blobs, request);
        if (loaded == Role1CutoverParkingRequestStatus::Empty) {
            begun = true;
            return true;
        }
        if (loaded != Role1CutoverParkingRequestStatus::Ok) {
            quarantined = quarantined ||
                loaded == Role1CutoverParkingRequestStatus::Quarantined ||
                loaded ==
                    Role1CutoverParkingRequestStatus::DivergentSlots ||
                request_store.quarantined();
            uncertain_restart = !quarantined;
            return false;
        }

        // The durable request is now known to exist.  The complete heavy
        // arena must be reserved before any physical-root binding or writer
        // recovery latch.  Failure is restart-only; falling through to normal
        // runtime would strand an authenticated durable request.
        pending = true;
        if (!reserveHeavyMemory() ||
            heavy_memory.overlaps(
                boot_scratch.data(), boot_scratch.capacity())) {
            uncertain_restart = true;
            releaseHeavyMemory();
            return false;
        }
        Role1CutoverParkingAdapterWorkingSet *const working = workingSet();
        if (working == nullptr) {
            uncertain_restart = true;
            releaseHeavyMemory();
            return false;
        }
        bool entered = false;
        bool roots_bound = false;
        {
            ScopedRole1CutoverParkingAdapterWork working_guard(*working);
            entered = working_guard.entered();
            if (entered) {
                roots_bound = bindRequestToFreshPhysicalRoots(
                    boot_scratch, request);
            }
        }
        if (!entered || !roots_bound) {
            quarantined = quarantined || request_store.quarantined();
            uncertain_restart = !quarantined;
            releaseHeavyMemory();
            return false;
        }
        recovered = true;
        begun = true;
        return true;
    }
};

ProductionRole1CutoverParkingAdapter::
ProductionRole1CutoverParkingAdapter() : impl_(nullptr) {}

ProductionRole1CutoverParkingAdapter::
~ProductionRole1CutoverParkingAdapter() {
    if (impl_ == nullptr) return;
    impl_->~Impl();
    CryptoProvider::secureZero(impl_, sizeof(*impl_));
    heap_caps_free(impl_);
    impl_ = nullptr;
}

bool ProductionRole1CutoverParkingAdapter::begin(
    PersistentState &state,
    AtomicPersistentStore &state_store,
    EspProtectedNvsStore &protected_store,
    AtomicOtaJournalStore &ota_journal_store,
    AtomicRole1MigrationTransportJournal &transport_journal,
    EspRole1MigrationTransportJournalBlobStore &transport_blobs,
    AtomicMigrationLifecycleLatch &lifecycle,
    AtomicMigrationAuthorityStore &authority,
    AtomicV5CapsuleStore &capsules,
    Role1CutoverParkingWriterBarrier &writer_barrier,
    AtomicPersistentStore::ScratchLease &boot_scratch
) {
    if (impl_ != nullptr) return false;
    static_assert(alignof(Impl) == kCutoverInternalObjectAlignment,
                  "Role-1 cutover owner alignment changed");
    void *const storage = heap_caps_aligned_alloc(
        alignof(Impl),
        sizeof(Impl), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (storage == nullptr) return false;
    impl_ = new (storage) Impl();
    // Availability reservation: keep only the exact 17,785-byte legacy arena
    // across normal Role-1 operation.  This happens before the protected
    // request store is opened/read, so failure is a recoverable boot resource
    // gate.  The larger typed working set remains lazy.
    if (!impl_->reserveLegacyMemory() ||
        impl_->heavy_memory.overlaps(impl_, sizeof(*impl_)) ||
        impl_->heavy_memory.overlaps(
            boot_scratch.data(), boot_scratch.capacity())) {
        impl_->releaseHeavyMemory();
        return false;
    }
    bool recovered = false;
    if (!impl_->beginBase(
            state, state_store, protected_store, ota_journal_store,
            transport_journal, transport_blobs, lifecycle, authority,
            capsules, writer_barrier, boot_scratch, recovered)) {
        impl_->releaseHeavyMemory();
        return false;
    }
    if (!recovered) return true;
    const uint8_t *const image_digest =
        impl_->request_store.selectedImageSha256();
    if (image_digest == nullptr ||
        impl_->recovery_permit_serial == UINT64_MAX) {
        impl_->quarantined = true;
        impl_->releaseHeavyMemory();
        return false;
    }
    Role1CutoverParkingRecoveryPermit permit;
    ++impl_->recovery_permit_serial;
    permit.valid_ = true;
    permit.issuer_ = this;
    permit.issuer_serial_ = impl_->recovery_permit_serial;
    permit.campaign_operation_id_ =
        impl_->request.campaign_operation_id;
    memcpy(permit.request_image_sha256_, image_digest,
           sizeof(permit.request_image_sha256_));
    const bool latched = writer_barrier.recoverCutoverParkingBoundary(
            permit) &&
        writer_barrier.cutoverParkingBoundaryLatched();
    permit.clear();
    if (!latched) {
        impl_->uncertain_restart = true;
        impl_->releaseHeavyMemory();
        return false;
    }
    impl_->advance_required = true;
    return true;
}

bool ProductionRole1CutoverParkingAdapter::ready() const {
    return impl_ != nullptr && impl_->begun &&
        impl_->heavy_memory.legacyReady(kLegacyPersistentV4EncodedBytes) &&
        (!impl_->pending || impl_->heavyMemoryReady()) &&
        !impl_->quarantined;
}

bool ProductionRole1CutoverParkingAdapter::durableRequestPending() const {
    return ready() && impl_->pending;
}

bool ProductionRole1CutoverParkingAdapter::cutoverAdvanceRequired() const {
    return durableRequestPending() && impl_->advance_required &&
        !impl_->uncertain_restart;
}

bool ProductionRole1CutoverParkingAdapter::
uncertainRestartRequested() const {
    return impl_ != nullptr && impl_->uncertain_restart;
}

bool ProductionRole1CutoverParkingAdapter::restartRequested() const {
    return impl_ != nullptr && impl_->restart_requested;
}

bool ProductionRole1CutoverParkingAdapter::quarantined() const {
    return impl_ != nullptr &&
        (impl_->quarantined || impl_->request_store.quarantined());
}

bool ProductionRole1CutoverParkingAdapter::
readyForAuthenticatedCutover() const {
    return ready() && !impl_->pending && !impl_->uncertain_restart &&
        impl_->writer_barrier != nullptr &&
        !impl_->writer_barrier->cutoverParkingBoundaryLatched();
}

bool ProductionRole1CutoverParkingAdapter::
maintenanceAdmissionDownstreamAnchor(
    bool &present,
    uint8_t image_hash[32]
) const {
    present = false;
    if (image_hash == nullptr) return false;
    CryptoProvider::secureZero(image_hash, 32);
    if (impl_ == nullptr || !impl_->begun || impl_->quarantined ||
        impl_->request_store.quarantined()) {
        return false;
    }
    const uint8_t *const selected =
        impl_->request_store.selectedImageSha256();
    if (selected == nullptr) return !impl_->pending;
    memcpy(image_hash, selected, 32);
    present = true;
    return true;
}

bool ProductionRole1CutoverParkingAdapter::
maintenanceAdmissionCommitEvidence(
    const LanMaintenanceAdmission &admission,
    uint8_t image_hash[32]
) const {
    if (image_hash == nullptr) return false;
    CryptoProvider::secureZero(image_hash, 32);
    if (impl_ == nullptr || !impl_->begun || impl_->quarantined ||
        admission.operation_kind !=
            LanMaintenanceOperationKind::MigrationCutover ||
        !impl_->request_store.loaded()) {
        return false;
    }
    uint8_t artifact_hash[32] = {};
    const ByteSpan artifact = {
        impl_->request.signed_operational_manifest,
        sizeof(impl_->request.signed_operational_manifest)};
    const bool exact =
        CryptoProvider::sha256(&artifact, 1, artifact_hash) ==
            CryptoStatus::Ok &&
        core::fixedBytesEqual(
            admission.board_id, impl_->request.board_id) &&
        core::fixedBytesEqual(
            admission.pairing_credential_id,
            impl_->request.pairing_credential_id) &&
        admission.key_id == impl_->request.credential_key_id &&
        admission.credential_generation ==
            impl_->request.credential_generation &&
        admission.credential_epoch == impl_->request.credential_epoch &&
        core::fixedBytesEqual(
            admission.campaign_operation_id,
            impl_->request.campaign_operation_id) &&
        bytesEqual(admission.artifact_hash, artifact_hash, 32);
    CryptoProvider::secureZero(artifact_hash, sizeof(artifact_hash));
    const uint8_t *const selected = exact
        ? impl_->request_store.selectedImageSha256() : nullptr;
    if (selected == nullptr) return false;
    memcpy(image_hash, selected, 32);
    return true;
}

Role1CutoverParkingIngressStatus
ProductionRole1CutoverParkingAdapter::preflightAuthenticatedCutover(
    const LanEnvelope &exact_envelope,
    const uint8_t *exact_frame,
    size_t exact_frame_length,
    const Role1MigrationAuthenticatedSessionBinding &live_binding,
    Role1MaintenanceIngressPlane ingress_plane
) {
    const bool known_ingress_plane = ingress_plane ==
            Role1MaintenanceIngressPlane::LegacyApplicationSession ||
        ingress_plane ==
            Role1MaintenanceIngressPlane::DirectMaintenanceSession;
    if (!known_ingress_plane || !readyForAuthenticatedCutover() ||
        exact_frame == nullptr || exact_frame_length == 0 ||
        core::fixedBytesAreZero(live_binding.session_nonce)) {
        return Role1CutoverParkingIngressStatus::NotReady;
    }
    if (!impl_->reserveHeavyMemory()) {
        impl_->releaseWorkingMemory();
        return Role1CutoverParkingIngressStatus::ResourceLimit;
    }
    if (impl_->heavy_memory.overlaps(impl_, sizeof(*impl_))) {
        impl_->quarantined = true;
        impl_->releaseHeavyMemory();
        return Role1CutoverParkingIngressStatus::Quarantined;
    }
    Role1CutoverParkingAdapterWorkingSet *const working_value =
        impl_->workingSet();
    if (working_value == nullptr) {
        impl_->releaseWorkingMemory();
        return Role1CutoverParkingIngressStatus::ResourceLimit;
    }
    if (working_value->active) {
        return Role1CutoverParkingIngressStatus::NotReady;
    }
    Impl::HeavyRetentionGuard heavy_retention(*impl_);
    ScopedRole1CutoverParkingAdapterWork working_guard(*working_value);
    if (!working_guard.entered()) {
        return Role1CutoverParkingIngressStatus::NotReady;
    }
    Role1CutoverParkingAdapterWorkingSet &working = *working_value;
    LanEnvelope &reparsed = working.envelope;
    LanMigrationCutoverRequest &parsed_request = working.parsed_request;
    if (parseLanEnvelope(
            exact_frame, exact_frame_length, reparsed) != LanStatus::Ok ||
        !envelopeEqual(exact_envelope, reparsed) ||
        parseMigrationCutoverRequest(
            reparsed, parsed_request) != LanStatus::Ok ||
        !core::fixedBytesEqual(
            live_binding.board_id, reparsed.board_id) ||
        !core::fixedBytesEqual(
            live_binding.pairing_credential_id,
            reparsed.pairing_credential_id) ||
        live_binding.credential_key_id != reparsed.key_id ||
        live_binding.credential_epoch != reparsed.epoch ||
        !core::fixedBytesEqual(
            live_binding.session_nonce, reparsed.session_nonce)) {
        CryptoProvider::secureZero(
            &parsed_request, sizeof(parsed_request));
        return Role1CutoverParkingIngressStatus::Rejected;
    }

    AtomicPersistentStore::ScratchLease scratch =
        impl_->state_store->acquireScratchLease();
    const bool scratch_isolated = scratch.valid() &&
        !impl_->heavy_memory.overlaps(
            scratch.data(), scratch.capacity());
    Role1MigrationTransportRecord &transport = working.transport;
    Role1MigrationTransportBootDecision &decision =
        working.transport_decision;
    const Role1MigrationTransportStatus transport_status =
        impl_->transport_journal->load(
            *impl_->transport_blobs, transport, decision);
    const StateCodecStatus state_status = scratch_isolated
        ? impl_->state_store->load(
              *impl_->protected_store, *impl_->state, scratch)
        : StateCodecStatus::ResourceLimit;
    Role1CutoverParkingRequestRecord &candidate = working.candidate;
    candidate.generation = 1;
    candidate.board_epoch = transport.campaign.board_epoch;
    candidate.board_id = transport.campaign.board_id;
    candidate.pairing_credential_id =
        transport.campaign.pairing_credential_id;
    candidate.credential_key_id = transport.campaign.credential_key_id;
    candidate.credential_generation =
        transport.campaign.credential_generation;
    candidate.credential_epoch = transport.campaign.credential_epoch;
    candidate.campaign_operation_id =
        parsed_request.campaign_operation_id;
    memcpy(candidate.signed_operational_manifest,
           parsed_request.signed_operational_manifest,
           sizeof(candidate.signed_operational_manifest));
    const bool exact =
        transport_status == Role1MigrationTransportStatus::Ok &&
        state_status == StateCodecStatus::Ok &&
        live_binding.session_serial == impl_->state->storage_generation &&
        (ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession ||
         reparsed.sequence ==
             impl_->state->pairing.next_receive_sequence) &&
        campaignAndStateExact(candidate, transport, decision, *impl_->state);
    CryptoProvider::secureZero(&transport, sizeof(transport));
    CryptoProvider::secureZero(&decision, sizeof(decision));
    const Role1CutoverParkingIngressStatus preflight_status = exact
        ? impl_->preflightAuthenticatedRequest(scratch, candidate)
        : Role1CutoverParkingIngressStatus::Rejected;
    scratch.release();
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    CryptoProvider::secureZero(
        &parsed_request, sizeof(parsed_request));
    if (!exact &&
        (transport_status ==
             Role1MigrationTransportStatus::Quarantined ||
         state_status == StateCodecStatus::Quarantined ||
         state_status == StateCodecStatus::DivergentSlots ||
         impl_->transport_journal->quarantined() ||
         impl_->state_store->quarantined())) {
        impl_->quarantined = true;
        heavy_retention.markBoundaryCrossed();
        return Role1CutoverParkingIngressStatus::Quarantined;
    }
    if (!scratch_isolated ||
        state_status == StateCodecStatus::ResourceLimit) {
        return Role1CutoverParkingIngressStatus::ResourceLimit;
    }
    if (preflight_status ==
            Role1CutoverParkingIngressStatus::Quarantined) {
        heavy_retention.markBoundaryCrossed();
    }
    return preflight_status;
}

Role1CutoverParkingIngressStatus
ProductionRole1CutoverParkingAdapter::acceptAuthenticatedCutover(
    const LanEnvelope &exact_envelope,
    const uint8_t *exact_frame,
    size_t exact_frame_length,
    const Role1MigrationAuthenticatedSessionBinding &live_binding,
    Role1MaintenanceIngressPlane ingress_plane
) {
    const bool known_ingress_plane =
        ingress_plane ==
            Role1MaintenanceIngressPlane::LegacyApplicationSession ||
        ingress_plane ==
            Role1MaintenanceIngressPlane::DirectMaintenanceSession;
    if (!known_ingress_plane || !readyForAuthenticatedCutover() ||
        exact_frame == nullptr ||
        exact_frame_length == 0 ||
        core::fixedBytesAreZero(live_binding.session_nonce)) {
        return Role1CutoverParkingIngressStatus::NotReady;
    }
    // This is the sole recoverable heavy-allocation gate for a live request.
    // It precedes parsing, protected-root reads, the writer latch, and request
    // publication.  Once the latch succeeds the same arena is retained until
    // a terminal/restart outcome; no later allocation is permitted.
    if (!impl_->reserveHeavyMemory()) {
        impl_->releaseWorkingMemory();
        return Role1CutoverParkingIngressStatus::ResourceLimit;
    }
    if (impl_->heavy_memory.overlaps(impl_, sizeof(*impl_))) {
        impl_->quarantined = true;
        impl_->releaseHeavyMemory();
        return Role1CutoverParkingIngressStatus::Quarantined;
    }
    Role1CutoverParkingAdapterWorkingSet *const working_value =
        impl_->workingSet();
    if (working_value == nullptr) {
        impl_->releaseWorkingMemory();
        return Role1CutoverParkingIngressStatus::ResourceLimit;
    }
    if (working_value->active) {
        // Another call owns the arena.  It alone decides whether the arena is
        // retained or released; a reentrant call must not destroy it.
        return Role1CutoverParkingIngressStatus::NotReady;
    }
    Impl::HeavyRetentionGuard heavy_retention(*impl_);
    ScopedRole1CutoverParkingAdapterWork working_guard(*working_value);
    if (!working_guard.entered()) {
        return Role1CutoverParkingIngressStatus::NotReady;
    }
    Role1CutoverParkingAdapterWorkingSet &working = *working_value;
    LanEnvelope &reparsed = working.envelope;
    LanMigrationCutoverRequest &parsed_request =
        working.parsed_request;
    if (parseLanEnvelope(
            exact_frame, exact_frame_length, reparsed) != LanStatus::Ok ||
        !envelopeEqual(exact_envelope, reparsed) ||
        parseMigrationCutoverRequest(
            reparsed, parsed_request) != LanStatus::Ok ||
        !core::fixedBytesEqual(
            live_binding.board_id, reparsed.board_id) ||
        !core::fixedBytesEqual(
            live_binding.pairing_credential_id,
            reparsed.pairing_credential_id) ||
        live_binding.credential_key_id != reparsed.key_id ||
        live_binding.credential_epoch != reparsed.epoch ||
        !core::fixedBytesEqual(
            live_binding.session_nonce, reparsed.session_nonce)) {
        CryptoProvider::secureZero(
            &parsed_request, sizeof(parsed_request));
        return Role1CutoverParkingIngressStatus::Rejected;
    }
    AtomicPersistentStore::ScratchLease scratch =
        impl_->state_store->acquireScratchLease();
    const bool scratch_isolated = scratch.valid() &&
        !impl_->heavy_memory.overlaps(
            scratch.data(), scratch.capacity());
    Role1MigrationTransportRecord &transport = working.transport;
    Role1MigrationTransportBootDecision &decision =
        working.transport_decision;
    const Role1MigrationTransportStatus transport_status =
        impl_->transport_journal->load(
            *impl_->transport_blobs, transport, decision);
    const StateCodecStatus state_status = scratch_isolated
        ? impl_->state_store->load(
              *impl_->protected_store, *impl_->state, scratch)
        : StateCodecStatus::ResourceLimit;
    Role1CutoverParkingRequestRecord &candidate = working.candidate;
    candidate.generation = 1;
    candidate.board_epoch = transport.campaign.board_epoch;
    candidate.board_id = transport.campaign.board_id;
    candidate.pairing_credential_id =
        transport.campaign.pairing_credential_id;
    candidate.credential_key_id =
        transport.campaign.credential_key_id;
    candidate.credential_generation =
        transport.campaign.credential_generation;
    candidate.credential_epoch =
        transport.campaign.credential_epoch;
    candidate.campaign_operation_id =
        parsed_request.campaign_operation_id;
    memcpy(candidate.signed_operational_manifest,
           parsed_request.signed_operational_manifest,
           sizeof(candidate.signed_operational_manifest));
    const bool exact =
        transport_status == Role1MigrationTransportStatus::Ok &&
        state_status == StateCodecStatus::Ok &&
        live_binding.session_serial == impl_->state->storage_generation &&
        (ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession ||
         reparsed.sequence ==
             impl_->state->pairing.next_receive_sequence) &&
        campaignAndStateExact(
            candidate, transport, decision, *impl_->state);
    CryptoProvider::secureZero(&transport, sizeof(transport));
    CryptoProvider::secureZero(&decision, sizeof(decision));
    const Role1CutoverParkingIngressStatus preflight_status = exact
        ? impl_->preflightAuthenticatedRequest(scratch, candidate)
        : Role1CutoverParkingIngressStatus::Rejected;
    scratch.release();
    if (!exact) {
        CryptoProvider::secureZero(&candidate, sizeof(candidate));
        CryptoProvider::secureZero(
            &parsed_request, sizeof(parsed_request));
        if (transport_status ==
                Role1MigrationTransportStatus::Quarantined ||
            state_status == StateCodecStatus::Quarantined ||
            state_status == StateCodecStatus::DivergentSlots ||
            impl_->transport_journal->quarantined() ||
            impl_->state_store->quarantined()) {
            impl_->quarantined = true;
            heavy_retention.markBoundaryCrossed();
            return Role1CutoverParkingIngressStatus::Quarantined;
        }
        return !scratch_isolated ||
                state_status == StateCodecStatus::ResourceLimit
            ? Role1CutoverParkingIngressStatus::ResourceLimit
            : Role1CutoverParkingIngressStatus::Rejected;
    }
    if (preflight_status != Role1CutoverParkingIngressStatus::Staged) {
        CryptoProvider::secureZero(&candidate, sizeof(candidate));
        CryptoProvider::secureZero(
            &parsed_request, sizeof(parsed_request));
        if (preflight_status ==
                Role1CutoverParkingIngressStatus::Quarantined) {
            heavy_retention.markBoundaryCrossed();
        }
        return preflight_status;
    }

    // The subsystem latches its global normal-plane gate before touching any
    // individual writer.  A later storage/ACK failure cannot reopen it during
    // this boot.
    const bool entered_boundary =
        impl_->writer_barrier->enterCutoverParkingBoundary(
            live_binding, candidate.campaign_operation_id);
    const bool boundary_latched =
        impl_->writer_barrier->cutoverParkingBoundaryLatched();
    if (boundary_latched) heavy_retention.markBoundaryCrossed();
    const bool latched = entered_boundary && boundary_latched;
    if (!latched) {
        impl_->uncertain_restart = true;
        heavy_retention.markBoundaryCrossed();
        CryptoProvider::secureZero(&candidate, sizeof(candidate));
        CryptoProvider::secureZero(
            &parsed_request, sizeof(parsed_request));
        return Role1CutoverParkingIngressStatus::NotReady;
    }

    // Retain the exact in-RAM operation identity as soon as the irreversible
    // same-boot writer latch closes.  If the NVS transaction is non-durable or
    // its fresh reopen fails, the subsequent uncertain-close callback can
    // still authenticate this operation and request a safe reboot without
    // falsely converting a transient storage failure into media divergence.
    impl_->request = candidate;

    Role1CutoverParkingRequestRecord &stored = working.stored;
    Role1CutoverParkingRequestStatus staged =
        impl_->request_store.stageExact(
            impl_->request_blobs, candidate, stored);
    if (staged != Role1CutoverParkingRequestStatus::Ok &&
        staged != Role1CutoverParkingRequestStatus::AlreadyStaged) {
        // A torn first/second write may already be recoverable.  Re-open both
        // slots now; never infer durability from the failed status alone.
        Role1CutoverParkingRequestRecord &recovered =
            working.recovered;
        const Role1CutoverParkingRequestStatus reloaded =
            impl_->request_store.load(impl_->request_blobs, recovered);
        if (reloaded == Role1CutoverParkingRequestStatus::Ok &&
            role1CutoverParkingRequestsEqual(candidate, recovered)) {
            stored = recovered;
            staged = Role1CutoverParkingRequestStatus::Ok;
        }
        CryptoProvider::secureZero(&recovered, sizeof(recovered));
    }
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    CryptoProvider::secureZero(
        &parsed_request, sizeof(parsed_request));
    const Role1CutoverParkingIngressStatus mapped = mapRequestStatus(staged);
    if (mapped == Role1CutoverParkingIngressStatus::Staged ||
        mapped == Role1CutoverParkingIngressStatus::AlreadyStaged) {
        impl_->request = stored;
        impl_->pending = true;
        impl_->ack_written = false;
        impl_->advance_required = false;
        heavy_retention.retain();
    } else if (mapped == Role1CutoverParkingIngressStatus::Quarantined) {
        impl_->quarantined = true;
        impl_->advance_required = false;
    } else {
        // The writer boundary is already closed.  Even an apparently clean
        // storage rejection is restart-only because request durability may be
        // ambiguous; the transient heavy arena is scrubbed on return.
        impl_->uncertain_restart = true;
        impl_->advance_required = false;
    }
    CryptoProvider::secureZero(&stored, sizeof(stored));
    return mapped;
}

void ProductionRole1CutoverParkingAdapter::
authenticatedCutoverResultWritten(
    const core::RequestId &campaign_operation_id
) {
    if (!durableRequestPending() || impl_->uncertain_restart ||
        !requestIdEqual(
            campaign_operation_id,
            impl_->request.campaign_operation_id)) {
        if (impl_ != nullptr) {
            impl_->uncertain_restart = true;
            impl_->advance_required = false;
            impl_->releaseHeavyMemory();
        }
        return;
    }
    impl_->ack_written = true;
    impl_->advance_required = true;
}

void ProductionRole1CutoverParkingAdapter::
authenticatedCutoverResultUncertain(
    const core::RequestId &campaign_operation_id
) {
    if (impl_ == nullptr) return;
    if (core::fixedBytesAreZero(impl_->request.campaign_operation_id) ||
        !requestIdEqual(
            campaign_operation_id,
            impl_->request.campaign_operation_id)) {
        impl_->quarantined = true;
    }
    impl_->uncertain_restart = true;
    impl_->advance_required = false;
    impl_->releaseHeavyMemory();
}

Role1CutoverParkingStatus
ProductionRole1CutoverParkingAdapter::advanceOne(
    AtomicPersistentStore::ScratchLease &scratch
) {
    if (!cutoverAdvanceRequired() || !scratch.valid() ||
        !impl_->heavyMemoryReady() ||
        impl_->heavy_memory.overlaps(
            scratch.data(), scratch.capacity()) ||
        impl_->writer_barrier == nullptr ||
        !impl_->writer_barrier->cutoverParkingBoundaryLatched() ||
        !impl_->writer_barrier->cutoverParkingRuntimeTornDown()) {
        return Role1CutoverParkingStatus::InvalidArgument;
    }
    Role1CutoverParkingAdapterWorkingSet *const working_value =
        impl_->workingSet();
    if (working_value == nullptr) {
        impl_->uncertain_restart = true;
        impl_->advance_required = false;
        return Role1CutoverParkingStatus::InvalidArgument;
    }
    if (working_value->active) {
        return Role1CutoverParkingStatus::InvalidArgument;
    }
    Impl::HeavyRetentionGuard heavy_retention(*impl_, true);
    ScopedRole1CutoverParkingAdapterWork working_guard(*working_value);
    if (!working_guard.entered()) {
        impl_->uncertain_restart = true;
        impl_->advance_required = false;
        return Role1CutoverParkingStatus::InvalidArgument;
    }
    // Fail closed by default.  Only an explicitly enumerated intermediate
    // success below retains this pre-reserved arena for the next boundary.
    impl_->uncertain_restart = true;
    impl_->advance_required = false;
    Role1CutoverParkingAdapterWorkingSet &working = *working_value;
    Role1CutoverParkingRequestRecord &fresh_request =
        working.fresh_request;
    const Role1CutoverParkingRequestStatus request_status =
        impl_->request_store.load(
            impl_->request_blobs, fresh_request);
    if (request_status != Role1CutoverParkingRequestStatus::Ok ||
        !role1CutoverParkingRequestsEqual(
            impl_->request, fresh_request) ||
        !impl_->bindRequestToFreshPhysicalRoots(
            scratch, fresh_request)) {
        CryptoProvider::secureZero(
            &fresh_request, sizeof(fresh_request));
        impl_->quarantined = impl_->quarantined ||
            request_status ==
                Role1CutoverParkingRequestStatus::Quarantined ||
            request_status ==
                Role1CutoverParkingRequestStatus::DivergentSlots ||
            impl_->request_store.quarantined();
        if (impl_->quarantined) impl_->uncertain_restart = false;
        return impl_->quarantined
            ? Role1CutoverParkingStatus::Quarantined
            : Role1CutoverParkingStatus::RecoveryRequired;
    }

    MigrationAuthorityRecord &authority_record =
        working.authority_record;
    MigrationAuthorityMetadata &authority_metadata =
        working.authority_metadata;
    const MigrationAuthorityStatus authority_status = impl_->authority->load(
        *impl_->protected_store, *impl_->protected_store,
        scratch.data(), scratch.capacity(), authority_record,
        authority_metadata);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(
            &fresh_request, sizeof(fresh_request));
        CryptoProvider::secureZero(
            &authority_record, sizeof(authority_record));
        CryptoProvider::secureZero(
            &authority_metadata, sizeof(authority_metadata));
        if (authority_status == MigrationAuthorityStatus::Quarantined) {
            impl_->quarantined = true;
            impl_->uncertain_restart = false;
            return Role1CutoverParkingStatus::Quarantined;
        }
        return Role1CutoverParkingStatus::AuthorityFailure;
    }

    uint8_t *const legacy = impl_->heavy_memory.legacyData();
    CryptoProvider::secureZero(
        legacy, impl_->heavy_memory.legacyCapacity());
    size_t legacy_length = 0;
    const uint8_t active_slot = impl_->state_store->activeSlot();
    const bool raw_read = impl_->protected_store->readSlot(
        active_slot, legacy, kLegacyPersistentV4EncodedBytes,
        legacy_length);
    const StateCodecStatus decoded = raw_read &&
            legacy_length == kLegacyPersistentV4EncodedBytes
        ? decodePersistentState(
              legacy, legacy_length, *impl_->state)
        : StateCodecStatus::LengthMismatch;
    size_t canonical_length = 0;
    const StateCodecStatus canonical = decoded == StateCodecStatus::Ok
        ? encodePersistentState(
              *impl_->state, scratch.data(), scratch.capacity(),
              canonical_length)
        : decoded;
    const bool exact_raw = canonical == StateCodecStatus::Ok &&
        canonical_length == legacy_length &&
        bytesEqual(scratch.data(), legacy, legacy_length) &&
        verifyLegacySourceImageForV5(
            legacy, legacy_length, authority_record.source) ==
            V5CapsuleStatus::Ok &&
        impl_->state->board_epoch == fresh_request.board_epoch &&
        bytesEqual(impl_->state->provisioning.board_id.bytes,
                   fresh_request.board_id.bytes,
                   sizeof(fresh_request.board_id.bytes));
    CryptoProvider::secureZero(scratch.data(), scratch.capacity());
    if (!exact_raw) {
        CryptoProvider::secureZero(legacy,
                                   kLegacyPersistentV4EncodedBytes);
        CryptoProvider::secureZero(
            &fresh_request, sizeof(fresh_request));
        CryptoProvider::secureZero(
            &authority_record, sizeof(authority_record));
        CryptoProvider::secureZero(
            &authority_metadata, sizeof(authority_metadata));
        return Role1CutoverParkingStatus::EvidenceFailure;
    }

    OtaManifestV2 &operational_manifest = working.manifest;
    const bool decoded_manifest = decodeOtaManifestV2(
            fresh_request.signed_operational_manifest,
            sizeof(fresh_request.signed_operational_manifest),
            operational_manifest) == OtaStatus::Ok &&
        operational_manifest.image_role == OtaImageRole::V5Operational;
    if (!decoded_manifest) {
        CryptoProvider::secureZero(legacy,
                                   kLegacyPersistentV4EncodedBytes);
        CryptoProvider::secureZero(
            &fresh_request, sizeof(fresh_request));
        CryptoProvider::secureZero(
            &authority_record, sizeof(authority_record));
        CryptoProvider::secureZero(
            &authority_metadata, sizeof(authority_metadata));
        CryptoProvider::secureZero(
            &operational_manifest, sizeof(operational_manifest));
        return Role1CutoverParkingStatus::RequestRejected;
    }

    Role1CutoverParkingAuthenticatedRequest &request =
        working.authenticated_request;
    request.campaign_operation_id =
        fresh_request.campaign_operation_id;
    request.signed_operational_manifest = operational_manifest;
    CryptoProvider::secureZero(
        &operational_manifest, sizeof(operational_manifest));
    working.evidence = new (working.evidence_storage)
        ProductionRole1CutoverParkingEvidenceSource(
        *impl_->state, *impl_->state_store, *impl_->protected_store,
        *impl_->capsules, *impl_->lifecycle, scratch, authority_record);
    working.live_roots = new (working.live_roots_storage)
        ProductionRole1MigrationConsumedLiveRootVerifier(
        *impl_->state_store, scratch, *impl_->protected_store,
        *impl_->protected_store, *impl_->protected_store,
        *impl_->protected_store, *impl_->lifecycle,
        *impl_->protected_store, *working.evidence,
        *impl_->protected_store,
        *impl_->state, working.migration_boot_working);
    working.selector = new (working.selector_storage)
        EspRole1RescueMaintenanceBootSelector(
        *impl_->authority, *impl_->protected_store,
        *impl_->protected_store, *impl_->ota_journal_store,
        *impl_->protected_store, scratch.data(), scratch.capacity(),
        working.boot_selection_working);
    OtaJournalRecord &ota_record = working.ota_record;
    initializeOtaJournalNone(ota_record);
    Role1MigrationTransportRecord &transport_record =
        working.orchestrator_transport;
    working.orchestrator = new (
        working.orchestrator_storage) Role1CutoverParkingOrchestrator(
        *impl_->authority, *impl_->protected_store,
        *impl_->protected_store, authority_record, authority_metadata,
        impl_->operational_intent, *impl_->protected_store,
        *impl_->lifecycle, *impl_->protected_store,
        *impl_->ota_journal_store, *impl_->protected_store, ota_record,
        *impl_->transport_journal, *impl_->transport_blobs,
        transport_record, *working.live_roots);
    // No fallible allocation or caller callback is permitted between the
    // final raw active-slot verification above and this core entry.
    const Role1CutoverParkingStatus status =
        working.orchestrator->advance(
            request, *working.evidence, *working.selector,
            working.core, legacy, legacy_length, scratch.data(),
            scratch.capacity());
    working.destroyViews();
    CryptoProvider::secureZero(legacy,
                               kLegacyPersistentV4EncodedBytes);
    CryptoProvider::secureZero(&request, sizeof(request));
    CryptoProvider::secureZero(
        &fresh_request, sizeof(fresh_request));
    CryptoProvider::secureZero(
        &authority_record, sizeof(authority_record));
    CryptoProvider::secureZero(
        &authority_metadata, sizeof(authority_metadata));
    CryptoProvider::secureZero(&ota_record, sizeof(ota_record));
    CryptoProvider::secureZero(
        &transport_record, sizeof(transport_record));
    if (status == Role1CutoverParkingStatus::BootSelectionApplied ||
        status ==
            Role1CutoverParkingStatus::BootSelectionAlreadyApplied) {
        impl_->uncertain_restart = false;
        impl_->restart_requested = true;
        impl_->advance_required = false;
    } else if (status == Role1CutoverParkingStatus::Quarantined) {
        impl_->uncertain_restart = false;
        impl_->quarantined = true;
        impl_->advance_required = false;
    } else if (
        status == Role1CutoverParkingStatus::PeerReplicationRequired ||
        status == Role1CutoverParkingStatus::AuthorityPeersArmed ||
        status == Role1CutoverParkingStatus::LegacyForbiddenCommitted ||
        status == Role1CutoverParkingStatus::ParkingTransactionCommitted ||
        status == Role1CutoverParkingStatus::BootSelectionJournalCommitted) {
        impl_->uncertain_restart = false;
        impl_->advance_required = true;
        heavy_retention.retain();
    }
    return status;
}

} // namespace production
} // namespace rangelink

#endif
