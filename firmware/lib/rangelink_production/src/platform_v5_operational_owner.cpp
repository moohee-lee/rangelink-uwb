#include "rangelink_production/platform_v5_operational_owner.h"

#include <new>
#include <string.h>

#include "rangelink_production/crypto_provider.h"

#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_OTA_IMAGE_ROLE) && \
    RANGELINK_OTA_IMAGE_ROLE == 3
#include <esp_chip_info.h>
#include <esp_flash.h>
#include <esp_heap_caps.h>
#include <esp_mac.h>
#include <esp_system.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "rangelink_production/platform_migration.h"
#include "rangelink_production/platform_ota.h"
#include "rangelink_production/platform_security.h"
#endif

namespace rangelink {
namespace production {
namespace {

#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_OTA_IMAGE_ROLE) && \
    RANGELINK_OTA_IMAGE_ROLE == 3
bool bytesNonzero(const uint8_t *bytes, size_t length) {
    uint8_t combined = 0;
    if (bytes == nullptr) return false;
    for (size_t index = 0; index < length; ++index) {
        combined = static_cast<uint8_t>(combined | bytes[index]);
    }
    return combined != 0;
}
#endif

bool capabilityExact(
    const OtaImageCapabilityBinding &left,
    const OtaImageCapabilityBinding &right
) {
    return CryptoProvider::constantTimeEqual(
               left.product_id, right.product_id,
               sizeof(left.product_id)) &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.verified_image_length == right.verified_image_length;
}

bool observedImageExact(
    const OtaObservedImage &left,
    const OtaObservedImage &right
) {
    return left.evidence_status == right.evidence_status &&
        otaPartitionIdentityEqual(left.partition, right.partition) &&
        left.image_size == right.image_size &&
        CryptoProvider::constantTimeEqual(
            left.image_digest, right.image_digest,
            sizeof(left.image_digest)) &&
        left.software_version == right.software_version &&
        left.secure_version == right.secure_version &&
        left.state == right.state &&
        capabilityExact(left.capability, right.capability);
}

bool protectedStateExact(
    const OtaObservedProtectedState &left,
    const OtaObservedProtectedState &right
) {
    return left.status == right.status &&
        left.board_identity_provisioned ==
            right.board_identity_provisioned &&
        CryptoProvider::constantTimeEqual(
            left.board_id, right.board_id, sizeof(left.board_id)) &&
        left.active_generation == right.active_generation &&
        CryptoProvider::constantTimeEqual(
            left.active_digest, right.active_digest,
            sizeof(left.active_digest)) &&
        left.installed_software_version ==
            right.installed_software_version &&
        left.minimum_secure_version == right.minimum_secure_version &&
        left.ota_pending_confirmation == right.ota_pending_confirmation &&
        left.ota_pending_partition == right.ota_pending_partition &&
        left.ota_pending_software_version ==
            right.ota_pending_software_version &&
        left.ota_pending_secure_version ==
            right.ota_pending_secure_version &&
        CryptoProvider::constantTimeEqual(
            left.ota_pending_image_digest,
            right.ota_pending_image_digest,
            sizeof(left.ota_pending_image_digest));
}

bool selectionLeaseExact(
    const OtaSelectionLease &left,
    const OtaSelectionLease &right
) {
    return left.status == right.status && left.purpose == right.purpose &&
        left.boot_session_nonce == right.boot_session_nonce &&
        left.journal_generation == right.journal_generation &&
        CryptoProvider::constantTimeEqual(
            left.transaction_digest, right.transaction_digest,
            sizeof(left.transaction_digest)) &&
        otaPartitionIdentityEqual(
            left.destination_partition, right.destination_partition);
}

bool observationExact(
    const OtaBootObservation &left,
    const OtaBootObservation &right
) {
    return left.status == right.status &&
        left.journal_quality == right.journal_quality &&
        left.current_boot_session_nonce == right.current_boot_session_nonce &&
        otaPartitionIdentityEqual(left.canonical_ota0, right.canonical_ota0) &&
        otaPartitionIdentityEqual(left.canonical_ota1, right.canonical_ota1) &&
        otaPartitionIdentityEqual(
            left.running_partition, right.running_partition) &&
        otaPartitionIdentityEqual(left.boot_partition, right.boot_partition) &&
        left.running_state == right.running_state &&
        observedImageExact(left.running_image, right.running_image) &&
        observedImageExact(left.source, right.source) &&
        observedImageExact(left.target, right.target) &&
        protectedStateExact(left.protected_state, right.protected_state) &&
        left.hardware_secure_floor_status ==
            right.hardware_secure_floor_status &&
        left.hardware_secure_floor == right.hardware_secure_floor &&
        selectionLeaseExact(left.selection_lease, right.selection_lease) &&
        left.local_health == right.local_health;
}

bool rangesOverlap(
    const uint8_t *left,
    size_t left_length,
    const uint8_t *right,
    size_t right_length
) {
    if (left == nullptr || right == nullptr || left_length == 0 ||
        right_length == 0) {
        return false;
    }
    const uintptr_t left_begin = reinterpret_cast<uintptr_t>(left);
    const uintptr_t right_begin = reinterpret_cast<uintptr_t>(right);
    if (left_begin > UINTPTR_MAX - left_length ||
        right_begin > UINTPTR_MAX - right_length) {
        return true;
    }
    return left_begin < right_begin + right_length &&
        right_begin < left_begin + left_length;
}

#if (defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_OTA_IMAGE_ROLE) && \
     RANGELINK_OTA_IMAGE_ROLE == 3) || defined(RANGELINK_NATIVE_TESTING)

#if defined(RANGELINK_NATIVE_TESTING)
V5OperationalOwnerAllocationTestSnapshot g_owner_allocation_testing = {};
bool g_owner_allocation_fail_for_testing = false;
#endif

bool allocationAligned(const void *allocation, size_t alignment) {
    return allocation != nullptr && alignment != 0 &&
        (alignment & (alignment - 1U)) == 0 &&
        reinterpret_cast<uintptr_t>(allocation) % alignment == 0;
}

void *allocateV5OperationalOwnerStorage(size_t size, size_t alignment) {
#if defined(RANGELINK_NATIVE_TESTING)
    ++g_owner_allocation_testing.allocation_attempts;
    g_owner_allocation_testing.last_allocation_size = size;
    g_owner_allocation_testing.last_allocation_alignment = alignment;
    if (g_owner_allocation_fail_for_testing) return nullptr;
#endif
    if (size == 0 || alignment == 0 ||
        (alignment & (alignment - 1U)) != 0) {
        return nullptr;
    }
#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_OTA_IMAGE_ROLE) && \
    RANGELINK_OTA_IMAGE_ROLE == 3
    void *const allocation = heap_caps_aligned_alloc(
        alignment, size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
#else
    void *const allocation = ::operator new(size, std::nothrow);
#endif
    if (!allocationAligned(allocation, alignment)) {
        if (allocation != nullptr) {
            CryptoProvider::secureZero(allocation, size);
#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_OTA_IMAGE_ROLE) && \
    RANGELINK_OTA_IMAGE_ROLE == 3
            heap_caps_free(allocation);
#else
            ::operator delete(allocation);
#endif
        }
        return nullptr;
    }
    CryptoProvider::secureZero(allocation, size);
#if defined(RANGELINK_NATIVE_TESTING)
    ++g_owner_allocation_testing.successful_allocations;
    ++g_owner_allocation_testing.live_allocations;
#endif
    return allocation;
}

void releaseV5OperationalOwnerStorage(void *allocation, size_t size) {
    if (allocation == nullptr) return;
    CryptoProvider::secureZero(allocation, size);
#if defined(RANGELINK_NATIVE_TESTING)
    const uint8_t *const bytes = static_cast<const uint8_t *>(allocation);
    uint8_t aggregate = 0;
    for (size_t index = 0; index < size; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    g_owner_allocation_testing.last_release_zeroized = aggregate == 0;
    ++g_owner_allocation_testing.releases;
    if (g_owner_allocation_testing.live_allocations != 0) {
        --g_owner_allocation_testing.live_allocations;
    }
#endif
#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_OTA_IMAGE_ROLE) && \
    RANGELINK_OTA_IMAGE_ROLE == 3
    heap_caps_free(allocation);
#else
    ::operator delete(allocation);
#endif
}

#if defined(RANGELINK_NATIVE_TESTING)
struct alignas(max_align_t) V5OperationalOwnerAllocationProbe {
    uint8_t secret[257];
    bool *destructor_observed;

    explicit V5OperationalOwnerAllocationProbe(bool &destroyed)
        : secret{}, destructor_observed(&destroyed) {
        memset(secret, 0xa5, sizeof(secret));
    }

    ~V5OperationalOwnerAllocationProbe() {
        if (destructor_observed != nullptr) *destructor_observed = true;
        CryptoProvider::secureZero(secret, sizeof(secret));
        destructor_observed = nullptr;
    }
};
#endif

#endif

} // namespace

#if defined(RANGELINK_NATIVE_TESTING)
void v5OperationalOwnerResetAllocationTesting() {
    g_owner_allocation_testing = {};
    g_owner_allocation_fail_for_testing = false;
}

void v5OperationalOwnerSetAllocationFailureForTesting(bool fail) {
    g_owner_allocation_fail_for_testing = fail;
}

V5OperationalOwnerAllocationTestSnapshot
v5OperationalOwnerAllocationSnapshotForTesting() {
    return g_owner_allocation_testing;
}

bool v5OperationalOwnerExerciseAllocationForTesting() {
    void *const storage = allocateV5OperationalOwnerStorage(
        sizeof(V5OperationalOwnerAllocationProbe),
        alignof(V5OperationalOwnerAllocationProbe));
    if (storage == nullptr) return false;
    bool destroyed = false;
    V5OperationalOwnerAllocationProbe *const probe =
        new (storage) V5OperationalOwnerAllocationProbe(destroyed);
    probe->~V5OperationalOwnerAllocationProbe();
    releaseV5OperationalOwnerStorage(
        storage, sizeof(V5OperationalOwnerAllocationProbe));
    return destroyed;
}

size_t v5OperationalOwnerAllocationProbeSizeForTesting() {
    return sizeof(V5OperationalOwnerAllocationProbe);
}

size_t v5OperationalOwnerAllocationProbeAlignmentForTesting() {
    return alignof(V5OperationalOwnerAllocationProbe);
}
#endif

bool v5OperationalOwnerRequiresFrozenLegacy(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal
) {
    return validateOtaJournalRecord(journal) == OtaJournalStatus::Ok &&
        journal.phase == OtaJournalPhase::Confirmed &&
        journal.transaction.kind == OtaTransactionKind::RescueToOperational &&
        (authority.phase == MigrationPhase::CutoverArmed ||
         authority.phase == MigrationPhase::Active);
}

bool v5OperationalBootObservationsExact(
    const OtaBootObservation &left,
    const OtaBootObservation &right
) {
    return observationExact(left, right);
}

bool v5OperationalPromotionRecoveryEligible(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    const V5OperationalPromotionRecoveryFacts &facts
) {
    return authority.phase == MigrationPhase::Active &&
        validateOtaJournalRecord(journal) == OtaJournalStatus::Ok &&
        journal.phase == OtaJournalPhase::None &&
        journal.transaction.kind == OtaTransactionKind::Unknown &&
        facts.capsule_status == V5CapsuleStatus::PromotionRequired &&
        facts.lifecycle_status == MigrationLifecycleStatus::Ok &&
        facts.lifecycle_state == MigrationLifecycleState::LegacyForbidden &&
        facts.journal_root_exact && facts.offline_security_passed &&
        facts.physical_observation_exact && facts.live_roots_exact;
}

bool v5OperationalOwnerBeginReconcilePass(
    V5OperationalOwnerRestartState &state
) {
    if (state.passes_started >=
            kV5OperationalOwnerMaximumReconcilePasses) {
        return false;
    }
    ++state.passes_started;
    return true;
}

bool v5OperationalOwnerRequestRestart(
    V5OperationalOwnerRestartState &state,
    V5OperationalOwnerRestartCause cause
) {
    bool *requested = nullptr;
    switch (cause) {
        case V5OperationalOwnerRestartCause::JournalRepair:
            requested = &state.journal_repair_restarted;
            break;
        case V5OperationalOwnerRestartCause::PublicationRecovery:
            requested = &state.publication_restarted;
            break;
        case V5OperationalOwnerRestartCause::ActivationReload:
            requested = &state.activation_restarted;
            break;
    }
    if (requested == nullptr || *requested ||
        state.passes_started >=
            kV5OperationalOwnerMaximumReconcilePasses) {
        return false;
    }
    *requested = true;
    return true;
}

V5OperationalLegacySourceSession::V5OperationalLegacySourceSession(
    uint8_t *buffer,
    size_t capacity
) : buffer_(buffer), capacity_(capacity), length_(0) {
    clear();
}

V5OperationalLegacySourceSession::~V5OperationalLegacySourceSession() {
    clear();
}

bool V5OperationalLegacySourceSession::prepare(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    StateBlobStore &legacy_blobs,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    clear();
    if (!v5OperationalOwnerRequiresFrozenLegacy(authority, journal)) {
        return true;
    }
    const V5LegacySourceIdentity &expected = authority.source;
    if (buffer_ == nullptr || capacity_ < expected.encoded_length ||
        expected.encoded_length == 0 ||
        expected.encoded_length > kPersistentImageMaximumBytes ||
        workspace == nullptr ||
        workspace_capacity < kPersistentImageMaximumBytes ||
        rangesOverlap(buffer_, capacity_, workspace, workspace_capacity)) {
        return false;
    }
    for (uint8_t slot = 0; slot < 2U; ++slot) {
        size_t length = 0;
        if (!legacy_blobs.readSlot(
                slot, workspace, workspace_capacity, length)) {
            CryptoProvider::secureZero(workspace, workspace_capacity);
            clear();
            return false;
        }
        const bool exact = length == expected.encoded_length &&
            verifyLegacySourceImageForV5(workspace, length, expected) ==
                V5CapsuleStatus::Ok;
        if (exact) {
            memcpy(buffer_, workspace, length);
            length_ = length;
        }
        CryptoProvider::secureZero(workspace, workspace_capacity);
        if (exact) return true;
    }
    clear();
    return false;
}

V5OperationalLegacySourceView
V5OperationalLegacySourceSession::view() const {
    const V5OperationalLegacySourceView result = {
        loaded() ? buffer_ : nullptr,
        loaded() ? length_ : 0U,
    };
    return result;
}

bool V5OperationalLegacySourceSession::loaded() const {
    return buffer_ != nullptr && length_ != 0;
}

void V5OperationalLegacySourceSession::clear() {
    if (buffer_ != nullptr && capacity_ != 0) {
        CryptoProvider::secureZero(buffer_, capacity_);
    }
    length_ = 0;
}

#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_OTA_IMAGE_ROLE) && \
    RANGELINK_OTA_IMAGE_ROLE == 3

namespace {

class ProductionV5OperationalLiveRootVerifier final
    : public V5OperationalLiveRootVerifier {
public:
    ProductionV5OperationalLiveRootVerifier(
        PersistentState &decoded,
        uint8_t *workspace,
        size_t workspace_capacity
    ) : decoded_(decoded), workspace_(workspace),
        workspace_capacity_(workspace_capacity), hardware_{},
        boot_session_nonce_(0), journal_quality_(OtaJournalQuality::Clean),
        local_health_(OtaLocalHealth::Pending),
        ready_(false) {}

    bool begin(
        const HardwareSecurityStatus &hardware,
        uint64_t boot_session_nonce,
        OtaJournalQuality journal_quality,
        OtaLocalHealth local_health
    ) {
        hardware_ = hardware;
        boot_session_nonce_ = boot_session_nonce;
        journal_quality_ = journal_quality;
        local_health_ = local_health;
        ready_ = hardware_.productionAuthorizationAllowed() &&
            journal_quality_ == OtaJournalQuality::Clean &&
            local_health_ == OtaLocalHealth::Passed &&
            boot_session_nonce_ != 0 && workspace_ != nullptr &&
            workspace_capacity_ >= kV5CapsuleMaximumBytes;
        return ready_;
    }

    bool verifyActivationCandidate(
        const MigrationAuthorityRecord &cutover_root,
        const OtaJournalRecord &confirmed_journal,
        const OtaBootObservation &fresh_observation
    ) override {
        if (!ready_ ||
            (cutover_root.phase != MigrationPhase::CutoverArmed &&
             cutover_root.phase != MigrationPhase::Active) ||
            confirmed_journal.phase != OtaJournalPhase::Confirmed ||
            confirmed_journal.transaction.kind !=
                OtaTransactionKind::RescueToOperational ||
            fresh_observation.current_boot_session_nonce !=
                boot_session_nonce_ || !immutableBoardIdentityExact(
                    cutover_root, decoded_)) {
            return false;
        }
        OtaBootObservation physical = {};
        const bool exact = platformBuildV5OperationalBootObservation(
            cutover_root, confirmed_journal, journal_quality_, decoded_,
            boot_session_nonce_, local_health_, workspace_, workspace_capacity_,
            physical);
        return exact && physical.status == OtaObservationStatus::Complete &&
            observationExact(physical, fresh_observation);
    }

    bool verifyActiveLiveRoots(
        const MigrationAuthorityRecord &active_root,
        const MigrationAuthorityMetadata &authority_metadata,
        const V5CapsuleMetadata &capsule_metadata,
        uint8_t capsule_slot,
        const PersistentState &decoded_state,
        const OtaJournalRecord &logical_none_journal,
        const OtaBootObservation &fresh_observation
    ) override {
        if (!ready_ || active_root.phase != MigrationPhase::Active ||
            logical_none_journal.phase != OtaJournalPhase::None ||
            logical_none_journal.transaction.kind !=
                OtaTransactionKind::Unknown ||
            authority_metadata.record_generation !=
                active_root.record_generation ||
            authority_metadata.phase != MigrationPhase::Active ||
            capsule_slot != active_root.capsule.slot ||
            validateAuthorityCapsuleBinding(
                active_root, capsule_metadata, capsule_slot) !=
                MigrationAuthorityStatus::Ok ||
            decoded_state.storage_generation !=
                capsule_metadata.payload_storage_generation ||
            decoded_state.board_epoch != active_root.board_epoch ||
            fresh_observation.current_boot_session_nonce !=
                boot_session_nonce_ ||
            !immutableBoardIdentityExact(active_root, decoded_state)) {
            return false;
        }
        OtaBootObservation physical = {};
        return platformBuildV5OperationalBootObservation(
                   active_root, logical_none_journal, journal_quality_,
                   decoded_state, boot_session_nonce_, local_health_, workspace_,
                   workspace_capacity_, physical) &&
            physical.status == OtaObservationStatus::Complete &&
            physical.running_state == OtaPlatformImageState::Valid &&
            physical.hardware_secure_floor ==
                active_root.secure_floor.observed_hardware_secure_floor &&
            observationExact(physical, fresh_observation);
    }

private:
    bool immutableBoardIdentityExact(
        const MigrationAuthorityRecord &root,
        const PersistentState &state
    ) {
        uint8_t base_mac[6] = {};
        uint32_t flash_size = 0;
        esp_chip_info_t chip = {};
        esp_chip_info(&chip);
        const OfflineSecurityProbeReport offline =
            platformProbeOfflineSecurity(hardware_, state);
        const bool exact = esp_efuse_mac_get_default(base_mac) == ESP_OK &&
            bytesNonzero(base_mac, sizeof(base_mac)) &&
            esp_flash_get_size(nullptr, &flash_size) == ESP_OK &&
            flash_size != 0 && chip.cores != 0 &&
            offline.passed() && state.board_epoch == root.board_epoch &&
            state.provisioning.board_identity_provisioned &&
            CryptoProvider::constantTimeEqual(
                state.provisioning.board_id.bytes, root.board_id,
                sizeof(root.board_id));
        CryptoProvider::secureZero(base_mac, sizeof(base_mac));
        return exact;
    }

    PersistentState &decoded_;
    uint8_t *workspace_;
    size_t workspace_capacity_;
    HardwareSecurityStatus hardware_;
    uint64_t boot_session_nonce_;
    OtaJournalQuality journal_quality_;
    OtaLocalHealth local_health_;
    bool ready_;
};

ProductionV5OperationalOwnerStatus mapBoot(
    ProductionV5OperationalBootStatus status
) {
    switch (status) {
        case ProductionV5OperationalBootStatus::ActiveRuntimeReady:
            return ProductionV5OperationalOwnerStatus::ActiveRuntimeReady;
        case ProductionV5OperationalBootStatus::ForwardRollbackRequired:
            return ProductionV5OperationalOwnerStatus::ForwardRollbackRequired;
        case ProductionV5OperationalBootStatus::ResourceLimit:
            return ProductionV5OperationalOwnerStatus::ResourceLimit;
        case ProductionV5OperationalBootStatus::EvidenceMismatch:
        case ProductionV5OperationalBootStatus::InvalidArgument:
            return ProductionV5OperationalOwnerStatus::EvidenceMismatch;
        case ProductionV5OperationalBootStatus::StorageFailure:
            return ProductionV5OperationalOwnerStatus::StorageFailure;
        case ProductionV5OperationalBootStatus::Quarantined:
            return ProductionV5OperationalOwnerStatus::Quarantined;
        case ProductionV5OperationalBootStatus::RecoveryRequired:
            return ProductionV5OperationalOwnerStatus::RecoveryRequired;
    }
    return ProductionV5OperationalOwnerStatus::Quarantined;
}

ProductionV5OperationalOwnerStatus mapPublication(
    V5ActivePublicationStatus status
) {
    switch (status) {
        case V5ActivePublicationStatus::Published:
        case V5ActivePublicationStatus::NoPendingPublication:
            return ProductionV5OperationalOwnerStatus::RecoveryRequired;
        case V5ActivePublicationStatus::ResourceLimit:
            return ProductionV5OperationalOwnerStatus::ResourceLimit;
        case V5ActivePublicationStatus::StorageFailure:
            return ProductionV5OperationalOwnerStatus::StorageFailure;
        case V5ActivePublicationStatus::Quarantined:
            return ProductionV5OperationalOwnerStatus::Quarantined;
        case V5ActivePublicationStatus::InvalidArgument:
        case V5ActivePublicationStatus::EvidenceMismatch:
            return ProductionV5OperationalOwnerStatus::EvidenceMismatch;
        case V5ActivePublicationStatus::RecoveryRequired:
            return ProductionV5OperationalOwnerStatus::RecoveryRequired;
    }
    return ProductionV5OperationalOwnerStatus::Quarantined;
}

} // namespace

struct ProductionV5OperationalOwner::Impl {
    struct ReconcileWorkingSet final {
        MigrationAuthorityRecord authority_record;
        MigrationAuthorityMetadata authority_metadata;
        OtaJournalRecord journal;
        V5CapsuleMetadata capsule;
        OfflineSecurityProbeReport offline;

        ReconcileWorkingSet()
            : authority_record{}, authority_metadata{}, journal{}, capsule{},
              offline{} {}

        ~ReconcileWorkingSet() { clear(); }

        void clear() {
            CryptoProvider::secureZero(
                &authority_record, sizeof(authority_record));
            CryptoProvider::secureZero(
                &authority_metadata, sizeof(authority_metadata));
            CryptoProvider::secureZero(&journal, sizeof(journal));
            CryptoProvider::secureZero(&capsule, sizeof(capsule));
            CryptoProvider::secureZero(&offline, sizeof(offline));
        }
    } reconcile_working;

    EspProtectedNvsStore blobs;
    AtomicMigrationAuthorityStore authority;
    AtomicOtaJournalStore ota;
    AtomicV5CapsuleStore capsules;
    AtomicMigrationLifecycleLatch lifecycle;
    EspMigrationEvidenceVerifier migration_evidence;
    PersistentState decoded;
    uint8_t workspace[kV5CapsuleMaximumBytes];
    uint8_t frozen_legacy[kPersistentImageMaximumBytes];
    V5OperationalLegacySourceSession legacy_source;
    ProductionV5OperationalLiveRootVerifier live_roots;
    AtomicV5OperationalBootRootOps roots;
    ProductionV5OperationalBoot boot;
    V5ActivePublicationCoordinator publisher;
    V5ActiveWritePermit active_permit;
    HardwareSecurityStatus hardware;
    OtaBootObservation observation;
    uint64_t boot_session_nonce;
    uint64_t observation_sequence;
    ProductionV5OperationalOwnerStatus owner_status;
    TaskHandle_t owner_task;
    alignas(uint32_t) uint32_t reconcile_active;
    bool initialized;
    bool runtime_ready;

    Impl()
        : reconcile_working{}, blobs{}, authority{}, ota{}, capsules{}, lifecycle{},
          migration_evidence{}, decoded{}, workspace{}, frozen_legacy{},
          legacy_source(frozen_legacy, sizeof(frozen_legacy)),
          live_roots(decoded, workspace, sizeof(workspace)),
          roots(authority, blobs, blobs, ota, blobs, capsules, blobs,
                lifecycle, blobs, migration_evidence, live_roots, decoded,
                workspace, sizeof(workspace)),
          boot(roots), publisher(authority, blobs, blobs, capsules, blobs),
          active_permit{}, hardware{}, observation{}, boot_session_nonce(0),
          observation_sequence(0),
          owner_status(ProductionV5OperationalOwnerStatus::NotInitialized),
          owner_task(nullptr), reconcile_active(0), initialized(false),
          runtime_ready(false) {}

    ~Impl() {
        reconcile_working.clear();
        resetActivePermit();
        clearPersistentState(decoded);
        CryptoProvider::secureZero(workspace, sizeof(workspace));
        CryptoProvider::secureZero(frozen_legacy, sizeof(frozen_legacy));
        CryptoProvider::secureZero(&observation, sizeof(observation));
        CryptoProvider::secureZero(&hardware, sizeof(hardware));
        boot_session_nonce = 0;
        observation_sequence = 0;
        owner_task = nullptr;
        __atomic_store_n(&reconcile_active, UINT32_C(0), __ATOMIC_RELEASE);
        initialized = false;
        runtime_ready = false;
    }

    void resetActivePermit() {
        active_permit.~V5ActiveWritePermit();
        new (&active_permit) V5ActiveWritePermit();
    }

    void resetReconcileIteration() {
        reconcile_working.clear();
        runtime_ready = false;
        resetActivePermit();
        legacy_source.clear();
        clearPersistentState(decoded);
        CryptoProvider::secureZero(workspace, sizeof(workspace));
        CryptoProvider::secureZero(&observation, sizeof(observation));
    }

    bool freshBootNonce() {
        boot_session_nonce = 0;
        for (size_t attempt = 0; attempt < 2U && boot_session_nonce == 0;
             ++attempt) {
            if (CryptoProvider::randomBytes(
                    reinterpret_cast<uint8_t *>(&boot_session_nonce),
                    sizeof(boot_session_nonce)) != CryptoStatus::Ok) {
                return false;
            }
        }
        return boot_session_nonce != 0;
    }

    bool loadAuthorityPredecessor(
        const MigrationAuthorityRecord &root,
        V5CapsuleMetadata &metadata
    ) {
        // Promotion recovery and legacy activation are mutually exclusive.
        // Discard the untrusted promotion successor and reuse the normal
        // decoded-state slot for the authority-referenced predecessor.  The
        // publisher performs its own fresh durable successor reload after
        // this preflight, so no predecessor value crosses the mutation fence.
        clearPersistentState(decoded);
        CryptoProvider::secureZero(&metadata, sizeof(metadata));
        size_t length = 0;
        const bool read = root.capsule.slot <= 1U &&
            blobs.readCapsuleSlot(
                root.capsule.slot, workspace, sizeof(workspace), length);
        const V5CapsuleStatus decoded_status = read
            ? decodeV5Capsule(
                  workspace, length, decoded, metadata)
            : V5CapsuleStatus::IoFailure;
        const bool exact = decoded_status == V5CapsuleStatus::Ok &&
            validateAuthorityCapsuleBinding(
                root, metadata, root.capsule.slot) ==
                MigrationAuthorityStatus::Ok;
        CryptoProvider::secureZero(workspace, sizeof(workspace));
        if (!exact) {
            clearPersistentState(decoded);
            CryptoProvider::secureZero(&metadata, sizeof(metadata));
        }
        return exact;
    }

    bool factoryIdentityExact() {
        FactoryIdentityBindingV1 binding = {};
        const FactoryIdentityStatus status =
            platformLoadAndVerifyFactoryIdentity(
                blobs, decoded, workspace, sizeof(workspace), binding);
        CryptoProvider::secureZero(&binding, sizeof(binding));
        return status == FactoryIdentityStatus::Verified;
    }

    bool preflightPromotionRecovery(
        const MigrationAuthorityRecord &root,
        const MigrationAuthorityMetadata &metadata,
        const OtaJournalRecord &journal,
        OtaJournalQuality journal_quality
    ) {
        V5CapsuleMetadata predecessor = {};
        const bool logical_none =
            validateOtaJournalRecord(journal) == OtaJournalStatus::Ok &&
            journal.phase == OtaJournalPhase::None &&
            journal.transaction.kind == OtaTransactionKind::Unknown;
        const bool journal_root_exact =
            journal_quality == OtaJournalQuality::Clean &&
            v5OperationalJournalRootExact(
                root, journal, ota.hasActiveSlot(),
                ota.recoveredFromCorruptPeer());
        if (root.phase != MigrationPhase::Active || !logical_none ||
            !journal_root_exact ||
            !loadAuthorityPredecessor(root, predecessor) ||
            !factoryIdentityExact()) {
            clearPersistentState(decoded);
            return false;
        }
        const OfflineSecurityProbeReport offline =
            platformProbeOfflineSecurity(hardware, decoded);
        const OtaLocalHealth local_health = offline.passed()
            ? OtaLocalHealth::Passed : OtaLocalHealth::Failed;
        const MigrationLifecycleStatus lifecycle_status = lifecycle.load(
            blobs, root.board_id);
        const bool lifecycle_bound =
            lifecycle_status == MigrationLifecycleStatus::Ok &&
            lifecycle.bindAuthorityStorage(
                blobs, blobs, workspace, sizeof(workspace));
        MigrationLifecycleAttestation lifecycle_attestation;
        const bool lifecycle_exact = lifecycle_bound &&
            authority.issueLifecycleAttestation(
                lifecycle, lifecycle_attestation) ==
                MigrationAuthorityStatus::Ok &&
            lifecycle.state() == MigrationLifecycleState::LegacyForbidden;
        const bool observation_ready = offline.passed() &&
            platformBuildV5OperationalBootObservation(
                root, journal, journal_quality, decoded,
                boot_session_nonce, local_health, workspace,
                sizeof(workspace), observation);
        const bool verifier_ready = observation_ready &&
            migration_evidence.begin(ota, journal) &&
            live_roots.begin(
                hardware, boot_session_nonce, journal_quality, local_health);
        const bool live_exact = lifecycle_exact && verifier_ready &&
            live_roots.verifyActiveLiveRoots(
                root, metadata, predecessor, root.capsule.slot,
                decoded, journal, observation);
        const V5OperationalPromotionRecoveryFacts facts = {
            V5CapsuleStatus::PromotionRequired,
            lifecycle_status,
            lifecycle.state(),
            journal_root_exact,
            offline.passed(),
            observation_ready,
            live_exact,
        };
        const bool exact = v5OperationalPromotionRecoveryEligible(
            root, journal, facts);
        clearPersistentState(decoded);
        CryptoProvider::secureZero(workspace, sizeof(workspace));
        CryptoProvider::secureZero(&observation, sizeof(observation));
        return exact;
    }

    ProductionV5OperationalOwnerResult makeResult(
        ProductionV5OperationalOwnerStatus status,
        ProductionV5OperationalBootStatus boot_status,
        V5ActivePublicationStatus publication_status,
        bool ready
    ) {
        owner_status = status;
        runtime_ready = ready;
        if (!ready) {
            reconcile_working.clear();
            resetActivePermit();
            clearPersistentState(decoded);
            CryptoProvider::secureZero(workspace, sizeof(workspace));
            legacy_source.clear();
            CryptoProvider::secureZero(&observation, sizeof(observation));
        }
        return {status, boot_status, publication_status, ready};
    }
};

ProductionV5OperationalOwner::ProductionV5OperationalOwner()
    : impl_(nullptr) {
    // Exact Xtensa layout of the current storage interfaces and owner state;
    // retain the pin instead of silently widening this INTERNAL allocation.
    static_assert(sizeof(Impl) == 75160U,
                  "Role-3 owner INTERNAL allocation size changed");
    static_assert(alignof(Impl) == 8U,
                  "Role-3 owner INTERNAL allocation alignment changed");
    // This is the only owner allocation and it happens before begin() can
    // open NVS, mutate a durable root, or issue a permit. ESP32 accepts only
    // INTERNAL 8-bit-capable memory; the alignment check fails closed rather
    // than falling back to PSRAM or a different heap.
    void *const storage = allocateV5OperationalOwnerStorage(
        sizeof(Impl), alignof(Impl));
    if (storage != nullptr) impl_ = new (storage) Impl();
}

ProductionV5OperationalOwner::~ProductionV5OperationalOwner() {
    Impl *const prior = impl_;
    impl_ = nullptr;
    if (prior == nullptr) return;
    // Run every nested destructor first (including authority working-set
    // leases and one-shot permits), then scrub the exact complete allocation
    // before returning it to the INTERNAL heap.
    prior->~Impl();
    releaseV5OperationalOwnerStorage(prior, sizeof(Impl));
}

ProductionV5OperationalOwnerResult ProductionV5OperationalOwner::begin() {
    if (impl_ == nullptr) {
        return {ProductionV5OperationalOwnerStatus::ResourceLimit,
                ProductionV5OperationalBootStatus::ResourceLimit,
                V5ActivePublicationStatus::ResourceLimit, false};
    }
    const TaskHandle_t current_task = xTaskGetCurrentTaskHandle();
    if (current_task == nullptr ||
        (impl_->owner_task != nullptr &&
         impl_->owner_task != current_task)) {
        return {ProductionV5OperationalOwnerStatus::SecurityFailure,
                ProductionV5OperationalBootStatus::EvidenceMismatch,
                V5ActivePublicationStatus::EvidenceMismatch, false};
    }
    impl_->owner_task = current_task;
    impl_->runtime_ready = false;
    impl_->hardware = impl_->blobs.begin();
    if (!impl_->hardware.productionAuthorizationAllowed() ||
        !impl_->freshBootNonce()) {
        impl_->initialized = false;
        return impl_->makeResult(
            ProductionV5OperationalOwnerStatus::SecurityFailure,
            ProductionV5OperationalBootStatus::EvidenceMismatch,
            V5ActivePublicationStatus::EvidenceMismatch, false);
    }
    impl_->initialized = true;
    return reconcile();
}

ProductionV5OperationalOwnerResult
ProductionV5OperationalOwner::reconcile() {
    if (impl_ == nullptr || !impl_->initialized || !impl_->blobs.ready()) {
        return {ProductionV5OperationalOwnerStatus::NotInitialized,
                ProductionV5OperationalBootStatus::RecoveryRequired,
                V5ActivePublicationStatus::RecoveryRequired, false};
    }
    if (impl_->owner_task == nullptr ||
        impl_->owner_task != xTaskGetCurrentTaskHandle()) {
        return {ProductionV5OperationalOwnerStatus::SecurityFailure,
                ProductionV5OperationalBootStatus::EvidenceMismatch,
                V5ActivePublicationStatus::EvidenceMismatch, false};
    }
    uint32_t expected_inactive = 0;
    if (!__atomic_compare_exchange_n(
            &impl_->reconcile_active, &expected_inactive, UINT32_C(1), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return {ProductionV5OperationalOwnerStatus::RecoveryRequired,
                ProductionV5OperationalBootStatus::RecoveryRequired,
                V5ActivePublicationStatus::RecoveryRequired, false};
    }
    struct ScopedReconcileGuard {
        uint32_t *active;
        ~ScopedReconcileGuard() {
            __atomic_store_n(active, UINT32_C(0), __ATOMIC_RELEASE);
        }
    } reconcile_guard{&impl_->reconcile_active};

    V5OperationalOwnerRestartState restart_state = {};
    struct ScopedWorkingSetClear final {
        Impl::ReconcileWorkingSet &working;
        ~ScopedWorkingSetClear() { working.clear(); }
    } working_clear{impl_->reconcile_working};
    while (v5OperationalOwnerBeginReconcilePass(restart_state)) {
    impl_->resetReconcileIteration();
    MigrationAuthorityRecord &authority_record =
        impl_->reconcile_working.authority_record;
    MigrationAuthorityMetadata &authority_metadata =
        impl_->reconcile_working.authority_metadata;
    MigrationAuthorityStatus authority_status = impl_->authority.load(
        impl_->blobs, impl_->blobs, impl_->workspace,
        sizeof(impl_->workspace), authority_record, authority_metadata);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        return impl_->makeResult(
            authority_status == MigrationAuthorityStatus::ResourceLimit
                ? ProductionV5OperationalOwnerStatus::ResourceLimit
                : authority_status == MigrationAuthorityStatus::Quarantined
                    ? ProductionV5OperationalOwnerStatus::Quarantined
                    : ProductionV5OperationalOwnerStatus::StorageFailure,
            ProductionV5OperationalBootStatus::RecoveryRequired,
            V5ActivePublicationStatus::RecoveryRequired, false);
    }

    V5ActivePublicationStatus publication_status =
        V5ActivePublicationStatus::NoPendingPublication;
    if (authority_record.phase != MigrationPhase::Active &&
        authority_record.phase != MigrationPhase::CutoverArmed) {
        return impl_->makeResult(
            ProductionV5OperationalOwnerStatus::EvidenceMismatch,
            ProductionV5OperationalBootStatus::EvidenceMismatch,
            publication_status, false);
    }

    OtaJournalRecord &journal = impl_->reconcile_working.journal;
    const OtaJournalStatus journal_status = impl_->ota.load(
        impl_->blobs, journal);
    if (journal_status != OtaJournalStatus::Ok) {
        return impl_->makeResult(
            journal_status == OtaJournalStatus::ResourceLimit
                ? ProductionV5OperationalOwnerStatus::ResourceLimit
                : journal_status == OtaJournalStatus::Quarantined
                    ? ProductionV5OperationalOwnerStatus::Quarantined
                    : ProductionV5OperationalOwnerStatus::StorageFailure,
            ProductionV5OperationalBootStatus::RecoveryRequired,
            publication_status, false);
    }
    const OtaJournalQuality journal_quality =
        impl_->ota.recoveredFromCorruptPeer()
        ? OtaJournalQuality::RecoveredCorruptPeer
        : OtaJournalQuality::Clean;
    if (journal_quality == OtaJournalQuality::RecoveredCorruptPeer) {
        // Repair may restore only a logically exact authority-bound root.  A
        // merely decodable record is not safe to replicate over its damaged
        // peer, because that would turn an inconsistent single copy into two
        // apparently healthy copies.
        const bool repairable_root = v5OperationalJournalRootExact(
            authority_record, journal, impl_->ota.hasActiveSlot(), false);
        if (!repairable_root ||
            !v5OperationalOwnerRequestRestart(
                restart_state,
                V5OperationalOwnerRestartCause::JournalRepair)) {
            return impl_->makeResult(
                ProductionV5OperationalOwnerStatus::RecoveryRequired,
                ProductionV5OperationalBootStatus::RecoveryRequired,
                publication_status, false);
        }
        const OtaJournalStatus repair_status =
            impl_->ota.repairRedundancy(impl_->blobs, journal);
        if (repair_status != OtaJournalStatus::Ok) {
            return impl_->makeResult(
                repair_status == OtaJournalStatus::ResourceLimit
                    ? ProductionV5OperationalOwnerStatus::ResourceLimit
                    : repair_status == OtaJournalStatus::Quarantined
                        ? ProductionV5OperationalOwnerStatus::Quarantined
                        : ProductionV5OperationalOwnerStatus::StorageFailure,
                ProductionV5OperationalBootStatus::RecoveryRequired,
                publication_status, false);
        }
        // A repaired peer is not authorization. The next bounded loop pass
        // scrubs all aliases/permits and rebuilds authority, journal, capsule,
        // lifecycle, offline, and physical roots without recursive stack use.
        continue;
    }
    if (!v5OperationalJournalRootExact(
            authority_record, journal, impl_->ota.hasActiveSlot(),
            impl_->ota.recoveredFromCorruptPeer())) {
        return impl_->makeResult(
            ProductionV5OperationalOwnerStatus::RecoveryRequired,
            ProductionV5OperationalBootStatus::RecoveryRequired,
            publication_status, false);
    }

    V5CapsuleMetadata &capsule = impl_->reconcile_working.capsule;
    const V5CapsuleStatus capsule_status = impl_->capsules.loadReferenced(
        impl_->blobs, authority_record.capsule, impl_->workspace,
        sizeof(impl_->workspace), impl_->decoded, capsule);
    if (capsule_status == V5CapsuleStatus::PromotionRequired) {
        if (!impl_->preflightPromotionRecovery(
                authority_record, authority_metadata, journal,
                journal_quality)) {
            return impl_->makeResult(
                ProductionV5OperationalOwnerStatus::EvidenceMismatch,
                ProductionV5OperationalBootStatus::EvidenceMismatch,
                V5ActivePublicationStatus::EvidenceMismatch, false);
        }
        if (!v5OperationalOwnerRequestRestart(
                restart_state,
                V5OperationalOwnerRestartCause::PublicationRecovery)) {
            return impl_->makeResult(
                ProductionV5OperationalOwnerStatus::RecoveryRequired,
                ProductionV5OperationalBootStatus::RecoveryRequired,
                V5ActivePublicationStatus::RecoveryRequired, false);
        }
        const V5ActivePublicationResult publication = impl_->publisher.recover(
            impl_->decoded, impl_->workspace, sizeof(impl_->workspace));
        publication_status = publication.status;
        if (publication.status != V5ActivePublicationStatus::Published) {
            return impl_->makeResult(
                mapPublication(publication.status),
                ProductionV5OperationalBootStatus::RecoveryRequired,
                publication.status, false);
        }
        // The preflight was only a mutation fence.  It never authorizes the
        // successor as a live root; discard every cached value and rebuild the
        // complete post-publication root set before issuing a permit.
        clearPersistentState(impl_->decoded);
        CryptoProvider::secureZero(
            impl_->workspace, sizeof(impl_->workspace));
        CryptoProvider::secureZero(
            &impl_->observation, sizeof(impl_->observation));
        continue;
    }
    if (capsule_status != V5CapsuleStatus::Ok ||
        validateAuthorityCapsuleBinding(
            authority_record, capsule, impl_->capsules.activeSlot()) !=
            MigrationAuthorityStatus::Ok) {
        return impl_->makeResult(
            capsule_status == V5CapsuleStatus::ResourceLimit
                ? ProductionV5OperationalOwnerStatus::ResourceLimit
                : capsule_status == V5CapsuleStatus::Quarantined ||
                        capsule_status == V5CapsuleStatus::DivergentSlots
                    ? ProductionV5OperationalOwnerStatus::Quarantined
                    : ProductionV5OperationalOwnerStatus::EvidenceMismatch,
            ProductionV5OperationalBootStatus::EvidenceMismatch,
            publication_status, false);
    }
    // The v5 capsule supplies the protected key/certificate observation, but
    // it is not a substitute for the immutable factory mirrors. Authenticate
    // and compare both FIB copies before offline health, publication/activation
    // authority, or a future normal runtime writer can be granted.
    if (!impl_->factoryIdentityExact()) {
        return impl_->makeResult(
            ProductionV5OperationalOwnerStatus::SecurityFailure,
            ProductionV5OperationalBootStatus::EvidenceMismatch,
            publication_status, false);
    }
    impl_->reconcile_working.offline =
        platformProbeOfflineSecurity(impl_->hardware, impl_->decoded);
    const OfflineSecurityProbeReport &offline =
        impl_->reconcile_working.offline;
    const OtaLocalHealth local_health = offline.passed()
        ? OtaLocalHealth::Passed : OtaLocalHealth::Failed;
    const bool observation_ready = journal_status == OtaJournalStatus::Ok &&
        platformBuildV5OperationalBootObservation(
            authority_record, journal, journal_quality, impl_->decoded,
            impl_->boot_session_nonce, local_health,
            impl_->workspace, sizeof(impl_->workspace),
            impl_->observation);
    if (journal_status != OtaJournalStatus::Ok || !offline.passed() ||
        !observation_ready ||
        !impl_->migration_evidence.begin(impl_->ota, journal) ||
        !impl_->live_roots.begin(
            impl_->hardware, impl_->boot_session_nonce, journal_quality,
            local_health)) {
        return impl_->makeResult(
            !offline.passed()
                ? ProductionV5OperationalOwnerStatus::SecurityFailure
                : journal_status == OtaJournalStatus::ResourceLimit
                ? ProductionV5OperationalOwnerStatus::ResourceLimit
                : journal_status == OtaJournalStatus::Quarantined
                    ? ProductionV5OperationalOwnerStatus::Quarantined
                    : ProductionV5OperationalOwnerStatus::EvidenceMismatch,
            ProductionV5OperationalBootStatus::EvidenceMismatch,
            publication_status, false);
    }
    const bool requires_legacy_source =
        v5OperationalOwnerRequiresFrozenLegacy(authority_record, journal);
    if (requires_legacy_source && restart_state.activation_restarted) {
        // A prior activation pass claimed to have installed Active/NONE. If a
        // fresh full reload still requires legacy, no second mutation attempt
        // is allowed in this call.
        return impl_->makeResult(
            ProductionV5OperationalOwnerStatus::RecoveryRequired,
            ProductionV5OperationalBootStatus::RecoveryRequired,
            publication_status, false);
    }
    if (!impl_->legacy_source.prepare(
            authority_record, journal, impl_->blobs, impl_->workspace,
            sizeof(impl_->workspace))) {
        return impl_->makeResult(
            ProductionV5OperationalOwnerStatus::EvidenceMismatch,
            ProductionV5OperationalBootStatus::EvidenceMismatch,
            publication_status, false);
    }
    if (impl_->observation_sequence == UINT64_MAX) {
        impl_->legacy_source.clear();
        return impl_->makeResult(
            ProductionV5OperationalOwnerStatus::Quarantined,
            ProductionV5OperationalBootStatus::Quarantined,
            publication_status, false);
    }
    ++impl_->observation_sequence;
    const V5OperationalBootContext context = {
        &impl_->observation,
        impl_->observation_sequence,
        impl_->legacy_source.view(),
    };
    const ProductionV5OperationalBootResult boot_result =
        impl_->boot.reconcile(context, impl_->active_permit);
    impl_->legacy_source.clear();
    CryptoProvider::secureZero(
        impl_->workspace, sizeof(impl_->workspace));
    CryptoProvider::secureZero(
        &impl_->observation, sizeof(impl_->observation));
    // Activation changes authority and journal roots during the first core
    // call.  Its pre-commit observation is deliberately rejected by the final
    // live-root comparison; start exactly one fresh Active/NONE pass instead
    // of allowing stale evidence to authorize runtime.
    if (requires_legacy_source &&
        boot_result.status ==
            ProductionV5OperationalBootStatus::EvidenceMismatch &&
        boot_result.checkpoint ==
            V5OperationalBootCheckpoint::ActiveLogicalNone) {
        if (!v5OperationalOwnerRequestRestart(
                restart_state,
                V5OperationalOwnerRestartCause::ActivationReload)) {
            return impl_->makeResult(
                ProductionV5OperationalOwnerStatus::RecoveryRequired,
                ProductionV5OperationalBootStatus::RecoveryRequired,
                publication_status, false);
        }
        continue;
    }
    const bool ready = boot_result.status ==
            ProductionV5OperationalBootStatus::ActiveRuntimeReady &&
        boot_result.active_runtime_allowed &&
        impl_->active_permit.valid();
    return impl_->makeResult(
        ready ? ProductionV5OperationalOwnerStatus::ActiveRuntimeReady
              : mapBoot(boot_result.status),
        boot_result.status, publication_status, ready);
    }
    // Reaching the pass bound means durable state failed to make the exact
    // expected progress. All iteration-scoped secrets and permits are scrubbed
    // before returning maintenance-only recovery.
    impl_->resetReconcileIteration();
    return impl_->makeResult(
        ProductionV5OperationalOwnerStatus::RecoveryRequired,
        ProductionV5OperationalBootStatus::RecoveryRequired,
        V5ActivePublicationStatus::RecoveryRequired, false);
}

bool ProductionV5OperationalOwner::activeRuntimeReady() const {
    return impl_ != nullptr && impl_->owner_task != nullptr &&
        impl_->owner_task == xTaskGetCurrentTaskHandle() &&
        __atomic_load_n(&impl_->reconcile_active, __ATOMIC_ACQUIRE) == 0U &&
        impl_->runtime_ready;
}

ProductionV5OperationalOwnerStatus
ProductionV5OperationalOwner::status() const {
    return impl_ == nullptr
        ? ProductionV5OperationalOwnerStatus::ResourceLimit
        : impl_->owner_task == nullptr ||
                impl_->owner_task != xTaskGetCurrentTaskHandle()
            ? ProductionV5OperationalOwnerStatus::SecurityFailure
            : __atomic_load_n(
                    &impl_->reconcile_active, __ATOMIC_ACQUIRE) != 0U
                ? ProductionV5OperationalOwnerStatus::RecoveryRequired
                : impl_->owner_status;
}

#endif

} // namespace production
} // namespace rangelink
