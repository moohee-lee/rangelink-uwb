#include "rangelink_production/platform_ota.h"

#include <new>
#include <string.h>

#include "rangelink_production/crypto_provider.h"

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_heap_caps.h>
#endif

namespace rangelink {
namespace production {
namespace {

#if defined(RANGELINK_NATIVE_TESTING)
ProductionOtaBootGuardAllocationTestSnapshot
    g_ota_boot_guard_allocation_testing = {};
bool g_ota_boot_guard_force_allocation_failure = false;
alignas(uint32_t) uint32_t g_ota_boot_guard_pause_after_begin_claim = 0;
alignas(uint32_t) uint32_t g_ota_boot_guard_begin_claim_observed = 0;
#endif

// Size-gated process owner.  The native concrete lifecycle fixture uses the
// same allocation size so allocation/free/scrub evidence remains sensitive to
// accidental production growth.  The ESP Impl has an independent static_assert
// immediately after its definition.
constexpr size_t kProductionOtaBootGuardOwnedBytes = 20400;
constexpr uint32_t kOtaBootGuardLifecycleUnbegun = UINT32_C(0);
constexpr uint32_t kOtaBootGuardLifecycleBeginActive = UINT32_C(1);
constexpr uint32_t kOtaBootGuardLifecycleLive = UINT32_C(2);
constexpr uint32_t kOtaBootGuardLifecycleReleaseActive = UINT32_C(3);
constexpr uint32_t kOtaBootGuardLifecycleReleased = UINT32_C(4);

void *allocateOtaBootGuardStorage(size_t bytes, size_t alignment) {
#if defined(RANGELINK_NATIVE_TESTING)
    ++g_ota_boot_guard_allocation_testing.allocation_attempts;
    g_ota_boot_guard_allocation_testing.last_allocation_size = bytes;
    g_ota_boot_guard_allocation_testing.last_allocation_alignment = alignment;
    if (g_ota_boot_guard_force_allocation_failure) return nullptr;
#endif
    if (bytes == 0 || alignment == 0 ||
        (alignment & (alignment - 1U)) != 0U) {
        return nullptr;
    }
#if defined(ARDUINO_ARCH_ESP32)
    void *storage = heap_caps_aligned_alloc(
        alignment, bytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
#else
    void *storage = ::operator new(bytes, std::nothrow);
#endif
    if (storage == nullptr) return nullptr;
    if ((reinterpret_cast<uintptr_t>(storage) % alignment) != 0U) {
        CryptoProvider::secureZero(storage, bytes);
#if defined(ARDUINO_ARCH_ESP32)
        heap_caps_free(storage);
#else
        ::operator delete(storage);
#endif
        return nullptr;
    }
    CryptoProvider::secureZero(storage, bytes);
#if defined(RANGELINK_NATIVE_TESTING)
    ++g_ota_boot_guard_allocation_testing.successful_allocations;
    ++g_ota_boot_guard_allocation_testing.live_allocations;
#endif
    return storage;
}

void releaseOtaBootGuardStorage(void *storage, size_t bytes) {
    if (storage == nullptr) return;
    CryptoProvider::secureZero(storage, bytes);
#if defined(RANGELINK_NATIVE_TESTING)
    const uint8_t *const scrubbed = static_cast<const uint8_t *>(storage);
    bool zeroized = true;
    for (size_t index = 0; index < bytes; ++index) {
        zeroized = zeroized && scrubbed[index] == 0U;
    }
    g_ota_boot_guard_allocation_testing.last_release_zeroized = zeroized;
    ++g_ota_boot_guard_allocation_testing.releases;
    if (g_ota_boot_guard_allocation_testing.live_allocations != 0U) {
        --g_ota_boot_guard_allocation_testing.live_allocations;
    }
#endif
#if defined(ARDUINO_ARCH_ESP32)
    heap_caps_free(storage);
#else
    ::operator delete(storage);
#endif
}

void *claimOtaBootGuardBeginStorage(
    uint32_t &lifecycle_state,
    size_t bytes,
    size_t alignment
) {
    uint32_t expected_unbegun = kOtaBootGuardLifecycleUnbegun;
    if (!__atomic_compare_exchange_n(
            &lifecycle_state, &expected_unbegun,
            kOtaBootGuardLifecycleBeginActive, false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return nullptr;
    }
#if defined(RANGELINK_NATIVE_TESTING)
    __atomic_store_n(
        &g_ota_boot_guard_begin_claim_observed, UINT32_C(1),
        __ATOMIC_RELEASE);
    while (__atomic_load_n(
               &g_ota_boot_guard_pause_after_begin_claim,
               __ATOMIC_ACQUIRE) != 0U) {
        // Native-only deterministic contention seam.  The production image
        // contains neither these globals nor this loop.
    }
#endif
    void *const storage = allocateOtaBootGuardStorage(bytes, alignment);
    if (storage == nullptr) {
        // Allocation is the sole retryable begin failure. No owner was
        // published and the caller has not yet exposed scratch/state/stores.
        __atomic_store_n(
            &lifecycle_state, kOtaBootGuardLifecycleUnbegun,
            __ATOMIC_RELEASE);
    }
    return storage;
}

void publishOtaBootGuardBeginFinished(uint32_t &lifecycle_state) {
    __atomic_store_n(
        &lifecycle_state, kOtaBootGuardLifecycleLive, __ATOMIC_RELEASE);
}

// Shared exact one-shot detach/destruct/free core.  Both the ESP pimpl and the
// native concrete lifecycle fixture expose the named terminal/borrow fields;
// the compiler specializes Cleanup at each callsite, so no indirect edge or
// hidden dynamic stack target is introduced.
template <typename Owned, typename Cleanup>
ProductionOtaBootGuardReleaseStatus releaseOtaBootGuardOwnedStorage(
    Owned *&implementation,
    uint32_t &lifecycle_state,
    ProductionOtaBootGuardReleaseMode mode,
    Cleanup cleanup
) {
    uint32_t expected_live = kOtaBootGuardLifecycleLive;
    if (!__atomic_compare_exchange_n(
            &lifecycle_state, &expected_live,
            kOtaBootGuardLifecycleReleaseActive, false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (expected_live == kOtaBootGuardLifecycleReleased) {
            return ProductionOtaBootGuardReleaseStatus::AlreadyReleased;
        }
        if (expected_live == kOtaBootGuardLifecycleBeginActive ||
            expected_live == kOtaBootGuardLifecycleReleaseActive) {
            return ProductionOtaBootGuardReleaseStatus::Busy;
        }
        return ProductionOtaBootGuardReleaseStatus::InvalidState;
    }
    struct ScopedReleaseClaim final {
        uint32_t &state;
        bool committed;
        ~ScopedReleaseClaim() {
            __atomic_store_n(
                &state,
                committed ? kOtaBootGuardLifecycleReleased
                          : kOtaBootGuardLifecycleLive,
                __ATOMIC_RELEASE);
        }
    } claim{lifecycle_state, false};

    Owned *const prior = implementation;
    const ProductionOtaBootGuardReleaseFacts facts = {
        prior != nullptr,
        prior != nullptr &&
            __atomic_load_n(&prior->begin_active, __ATOMIC_ACQUIRE) != 0U,
        prior != nullptr && prior->image_read_workspace_borrowed,
        prior != nullptr && prior->runtime_healthy,
        prior != nullptr && prior->maintenance_ready,
        prior != nullptr && prior->rescue_validation_write_ready,
        prior != nullptr && prior->terminal_observation_valid,
        prior == nullptr || prior->runtime_faulted,
    };
    const ProductionOtaBootGuardReleaseStatus decision =
        productionOtaBootGuardReleaseDecision(facts, mode);
    if (decision == ProductionOtaBootGuardReleaseStatus::AlreadyReleased) {
        claim.committed = true;
        return decision;
    }
    if (decision != ProductionOtaBootGuardReleaseStatus::Released) {
        return decision;
    }

    uint32_t expected_inactive = 0;
    if (!__atomic_compare_exchange_n(
            &prior->begin_active, &expected_inactive, UINT32_C(2), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return ProductionOtaBootGuardReleaseStatus::Busy;
    }
    implementation = nullptr;
    cleanup(prior);
    releaseOtaBootGuardStorage(prior, sizeof(Owned));
    claim.committed = true;
    return ProductionOtaBootGuardReleaseStatus::Released;
}

} // namespace

#if defined(RANGELINK_NATIVE_TESTING)
void productionOtaBootGuardResetAllocationTesting() {
    g_ota_boot_guard_allocation_testing = {};
    g_ota_boot_guard_force_allocation_failure = false;
    __atomic_store_n(
        &g_ota_boot_guard_pause_after_begin_claim, UINT32_C(0),
        __ATOMIC_RELEASE);
    __atomic_store_n(
        &g_ota_boot_guard_begin_claim_observed, UINT32_C(0),
        __ATOMIC_RELEASE);
}

void productionOtaBootGuardSetAllocationFailureForTesting(bool fail) {
    g_ota_boot_guard_force_allocation_failure = fail;
}

void productionOtaBootGuardSetBeginClaimPauseForTesting(bool pause) {
    __atomic_store_n(
        &g_ota_boot_guard_pause_after_begin_claim,
        pause ? UINT32_C(1) : UINT32_C(0), __ATOMIC_RELEASE);
}

bool productionOtaBootGuardBeginClaimObservedForTesting() {
    return __atomic_load_n(
               &g_ota_boot_guard_begin_claim_observed,
               __ATOMIC_ACQUIRE) != 0U;
}

ProductionOtaBootGuardAllocationTestSnapshot
productionOtaBootGuardAllocationSnapshotForTesting() {
    return g_ota_boot_guard_allocation_testing;
}

bool productionOtaBootGuardExerciseAllocationForTesting(
    size_t bytes,
    size_t alignment
) {
    void *const storage = allocateOtaBootGuardStorage(bytes, alignment);
    if (storage == nullptr) return false;
    memset(storage, 0xA5, bytes);
    releaseOtaBootGuardStorage(storage, bytes);
    return true;
}
#endif

} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32)

#include <esp_app_format.h>
#include <esp_efuse.h>
#include <esp_image_format.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <esp_system.h>
#include <esp_task_wdt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <mbedtls/sha256.h>
#include <utility>

#include "rangelink_production/ota_installer_contract.h"
#include "rangelink_production/ota_factory_normalization.h"
#include "rangelink_production/platform_legacy_ota.h"
#include "rangelink_production/platform_migration.h"
#include "rangelink_production/private_working_frame.h"
#include "rangelink_production/state_capsule_v5.h"

namespace rangelink {
namespace production {
namespace {

constexpr size_t kPartitionReadChunkBytes = 2048;
constexpr size_t kDescriptorOverlapBytes = kOtaImageDescriptorBytes - 1U;
constexpr size_t kFlashReadYieldIntervalBytes = 64U * 1024U;

struct FullImageEvidence {
    OtaObservedImage image;
    OtaImageDescriptor descriptor;
    bool descriptor_present;
    // True only when the inactive bytes are either positively classified as
    // ESP_ERR_IMAGE_INVALID or completely re-read without IO/hash failure.
    // Their content and descriptor are not trusted; this bit can only project
    // the physical slot as a sanitized, rewrite-only target.
    bool disposable_prewrite_target;
    size_t valid_descriptor_count;
};

// ProductionOtaInstaller is not instantiated by the selected role images, but
// it remains part of the compiled production TU and therefore must satisfy the
// same all-row stack contract. begin() and finish() are mutex-serialized and
// never overlap, so one pre-reserved Impl-owned bank safely serves both typed
// frames. ScopedPrivateWorkingFrame destroys the non-copyable capabilities and
// scrubs the complete bank on every return.
struct OtaInstallerBeginWorkingFrame final {
    OtaPartitionIdentity target_identity;
    OtaVerificationContext base_context;
    OtaV2VerificationContext v2_context;
    MigrationLegacyJournalIdentity journal_identity;
    MigrationLifecycleAttestation attestation;
    MigrationLegacyMutationPermit permit;

    OtaInstallerBeginWorkingFrame()
        : target_identity{}, base_context{}, v2_context{}, journal_identity{},
          attestation{}, permit{} {}
};

struct OtaInstallerFinishWorkingFrame final {
    uint8_t streamed_digest[32];
    FullImageEvidence target_evidence;
    uint8_t source_root_digest[32];
    size_t source_root_length;
    uint8_t target_root_digest[32];
    OtaTransactionContractInput contract;
    VerifiedOtaTransaction transaction;
    MigrationLegacyJournalIdentity journal_identity;
    MigrationLifecycleAttestation attestation;
    MigrationLegacyMutationPermit permit;

    OtaInstallerFinishWorkingFrame()
        : streamed_digest{}, target_evidence{}, source_root_digest{},
          source_root_length(0), target_root_digest{}, contract{},
          transaction{}, journal_identity{}, attestation{}, permit{} {}
};

constexpr size_t kOtaInstallerPrivateWorkingBytes = 2048;
static_assert(sizeof(OtaInstallerBeginWorkingFrame) <=
                  kOtaInstallerPrivateWorkingBytes,
              "OTA installer begin frame exceeds private bank");
static_assert(sizeof(OtaInstallerFinishWorkingFrame) <=
                  kOtaInstallerPrivateWorkingBytes,
              "OTA installer finish frame exceeds private bank");

bool shaStarts(mbedtls_sha256_context &context) {
    mbedtls_sha256_init(&context);
    return mbedtls_sha256_starts(&context, 0) == 0;
}

bool observedImageIdentityEqual(
    const OtaObservedImage &left,
    const OtaObservedImage &right
) {
    return left.evidence_status == right.evidence_status &&
        left.partition.slot == right.partition.slot &&
        left.partition.address == right.partition.address &&
        left.partition.size == right.partition.size &&
        left.image_size == right.image_size &&
        left.software_version == right.software_version &&
        left.secure_version == right.secure_version &&
        memcmp(left.image_digest, right.image_digest,
               sizeof(left.image_digest)) == 0 &&
        memcmp(left.capability.product_id, right.capability.product_id,
               sizeof(left.capability.product_id)) == 0 &&
        left.capability.role == right.capability.role &&
        left.capability.reader_abi == right.capability.reader_abi &&
        left.capability.writer_schema == right.capability.writer_schema &&
        left.capability.readable_schema_mask ==
            right.capability.readable_schema_mask &&
        left.capability.journal_abi == right.capability.journal_abi &&
        left.capability.authority_abi == right.capability.authority_abi &&
        left.capability.feature_mask == right.capability.feature_mask &&
        left.capability.verified_image_length ==
            right.capability.verified_image_length;
}

bool imageCapabilityEqual(
    const OtaImageCapabilityBinding &left,
    const OtaImageCapabilityBinding &right
) {
    return memcmp(left.product_id, right.product_id,
                  sizeof(left.product_id)) == 0 &&
        left.role == right.role &&
        left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.verified_image_length == right.verified_image_length;
}

bool transactionImageExact(
    const FullImageEvidence &observed,
    const OtaPartitionIdentity &partition,
    uint32_t image_size,
    const uint8_t image_digest[32],
    uint64_t software_version,
    uint32_t secure_version,
    const OtaImageCapabilityBinding &capability
) {
    return observed.image.evidence_status ==
            OtaImageEvidenceStatus::Verified &&
        observed.descriptor_present &&
        otaPartitionIdentityEqual(observed.image.partition, partition) &&
        observed.image.image_size == image_size &&
        CryptoProvider::constantTimeEqual(
            observed.image.image_digest, image_digest, 32) &&
        observed.image.software_version == software_version &&
        observed.image.secure_version == secure_version &&
        imageCapabilityEqual(observed.image.capability, capability);
}

PlatformOtaTargetEvidenceClass targetEvidenceClass(
    const FullImageEvidence &observed,
    bool full_image_valid
) {
    if (full_image_valid || observed.disposable_prewrite_target) {
        return PlatformOtaTargetEvidenceClass::DisposablePreWriteTarget;
    }
    switch (observed.image.evidence_status) {
        case OtaImageEvidenceStatus::ReadFailure:
            return PlatformOtaTargetEvidenceClass::IoFailure;
        case OtaImageEvidenceStatus::Unavailable:
            return PlatformOtaTargetEvidenceClass::ResourceFailure;
        case OtaImageEvidenceStatus::HashFailure:
            return PlatformOtaTargetEvidenceClass::HashFailure;
        case OtaImageEvidenceStatus::InvalidMetadata:
            return PlatformOtaTargetEvidenceClass::DescriptorMismatch;
        case OtaImageEvidenceStatus::Verified:
            return PlatformOtaTargetEvidenceClass::FullImageMismatch;
    }
    return PlatformOtaTargetEvidenceClass::IoFailure;
}

OtaPlatformImageState mapImageState(esp_ota_img_states_t state) {
    switch (state) {
        case ESP_OTA_IMG_NEW:
            return OtaPlatformImageState::New;
        case ESP_OTA_IMG_PENDING_VERIFY:
            return OtaPlatformImageState::PendingVerify;
        case ESP_OTA_IMG_VALID:
            return OtaPlatformImageState::Valid;
        case ESP_OTA_IMG_INVALID:
            return OtaPlatformImageState::Invalid;
        case ESP_OTA_IMG_ABORTED:
            return OtaPlatformImageState::Aborted;
        case ESP_OTA_IMG_UNDEFINED:
            return OtaPlatformImageState::Undefined;
    }
    return OtaPlatformImageState::Unknown;
}

bool partitionIdentity(
    const esp_partition_t *partition,
    OtaPartitionIdentity &identity
) {
    if (partition == nullptr || partition->type != ESP_PARTITION_TYPE_APP) {
        return false;
    }
    if (partition->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0) {
        identity.slot = OtaImageSlot::Ota0;
    } else if (partition->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_1) {
        identity.slot = OtaImageSlot::Ota1;
    } else {
        return false;
    }
    identity.address = partition->address;
    identity.size = partition->size;
    return isCanonicalOtaPartition(identity);
}

const esp_partition_t *canonicalPartition(OtaImageSlot slot) {
    const esp_partition_subtype_t subtype = slot == OtaImageSlot::Ota0
        ? ESP_PARTITION_SUBTYPE_APP_OTA_0
        : ESP_PARTITION_SUBTYPE_APP_OTA_1;
    const esp_partition_t *partition = esp_partition_find_first(
        ESP_PARTITION_TYPE_APP, subtype, nullptr);
    OtaPartitionIdentity identity = {};
    return partitionIdentity(partition, identity) ? partition : nullptr;
}

bool observeImageState(
    const esp_partition_t &partition,
    OtaPlatformImageState &state
) {
    esp_ota_img_states_t platform_state = ESP_OTA_IMG_UNDEFINED;
    const esp_err_t observed = esp_ota_get_state_partition(
        &partition, &platform_state);
    if (observed == ESP_ERR_NOT_FOUND) {
        state = OtaPlatformImageState::Undefined;
        return true;
    }
    if (observed != ESP_OK) {
        state = OtaPlatformImageState::Unknown;
        return false;
    }
    state = mapImageState(platform_state);
    return state != OtaPlatformImageState::Unknown;
}

bool readFullImageEvidence(
    const esp_partition_t &partition,
    uint64_t legacy_software_version,
    FullImageEvidence &output,
    uint8_t *borrowed_buffer = nullptr,
    size_t borrowed_buffer_capacity = 0
) {
    memset(&output, 0, sizeof(output));
    output.image.evidence_status = OtaImageEvidenceStatus::ReadFailure;
    if (!partitionIdentity(&partition, output.image.partition)) {
        output.image.evidence_status = OtaImageEvidenceStatus::InvalidMetadata;
        return false;
    }
    if (!observeImageState(partition, output.image.state)) return false;

    const esp_partition_pos_t position = {partition.address, partition.size};
    esp_image_metadata_t metadata = {};
    esp_app_desc_t app_description = {};
    // Parse *and* verify the complete ESP image (checksum/appended hash and,
    // when production Secure Boot is enabled, its signature) before treating
    // metadata or a descriptor inside the partition as evidence.
    const esp_err_t image_verification = esp_image_verify(
        ESP_IMAGE_VERIFY_SILENT, &position, &metadata);
    if (image_verification != ESP_OK) {
        output.disposable_prewrite_target =
            image_verification == ESP_ERR_IMAGE_INVALID;
        output.image.evidence_status = output.disposable_prewrite_target
            ? OtaImageEvidenceStatus::InvalidMetadata
            : OtaImageEvidenceStatus::ReadFailure;
        return false;
    }
    if (metadata.image_len == 0 || metadata.image_len > partition.size) {
        output.image.evidence_status = OtaImageEvidenceStatus::InvalidMetadata;
        return false;
    }
    if (esp_ota_get_partition_description(
            &partition, &app_description) != ESP_OK) {
        output.image.evidence_status = OtaImageEvidenceStatus::ReadFailure;
        return false;
    }
    if (app_description.secure_version == 0) {
        output.disposable_prewrite_target = true;
        output.image.evidence_status = OtaImageEvidenceStatus::InvalidMetadata;
        return false;
    }

    const size_t allocation = kPartitionReadChunkBytes +
        kDescriptorOverlapBytes;
    const bool borrowed = borrowed_buffer != nullptr;
    if (borrowed && borrowed_buffer_capacity < allocation) {
        output.image.evidence_status = OtaImageEvidenceStatus::Unavailable;
        return false;
    }
    uint8_t *buffer = borrowed_buffer;
    if (!borrowed) {
        buffer = static_cast<uint8_t *>(heap_caps_malloc(
            allocation, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    }
    if (buffer == nullptr) {
        output.image.evidence_status = OtaImageEvidenceStatus::Unavailable;
        return false;
    }
    mbedtls_sha256_context hash;
    bool ok = shaStarts(hash);
    size_t offset = 0;
    size_t carry = 0;
    size_t descriptor_count = 0;
    OtaImageDescriptor selected_descriptor = {};
    while (ok && offset < metadata.image_len) {
        const size_t remaining = metadata.image_len - offset;
        const size_t count = remaining < kPartitionReadChunkBytes
            ? remaining : kPartitionReadChunkBytes;
        ok = esp_partition_read(
                &partition, offset, buffer + carry, count) == ESP_OK &&
            mbedtls_sha256_update(&hash, buffer + carry, count) == 0;
        if (!ok) break;
        const size_t available = carry + count;
        for (size_t index = 0;
             index + kOtaImageDescriptorBytes <= available; ++index) {
            if (buffer[index] != 'R' || buffer[index + 1] != 'L' ||
                buffer[index + 2] != 'I' || buffer[index + 3] != 'C') {
                continue;
            }
            OtaImageDescriptor candidate = {};
            if (decodeOtaImageDescriptor(
                    buffer + index, kOtaImageDescriptorBytes, candidate) ==
                    OtaImageDescriptorStatus::Ok) {
                ++descriptor_count;
                selected_descriptor = candidate;
            }
        }
        carry = available < kDescriptorOverlapBytes
            ? available : kDescriptorOverlapBytes;
        memmove(buffer, buffer + available - carry, carry);
        offset += count;
        if (offset % kFlashReadYieldIntervalBytes == 0U) {
            taskYIELD();
            if (esp_task_wdt_status(nullptr) == ESP_OK) {
                (void)esp_task_wdt_reset();
            }
        }
    }
    uint8_t digest[32] = {};
    if (ok) ok = mbedtls_sha256_finish(&hash, digest) == 0;
    mbedtls_sha256_free(&hash);
    CryptoProvider::secureZero(buffer, allocation);
    if (!borrowed) heap_caps_free(buffer);
    if (!ok) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        output.image.evidence_status = OtaImageEvidenceStatus::HashFailure;
        return false;
    }

    output.image.image_size = static_cast<uint32_t>(metadata.image_len);
    memcpy(output.image.image_digest, digest, sizeof(output.image.image_digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    output.image.secure_version = app_description.secure_version;
    // The complete bytes were independently re-read and hashed with no IO
    // failure. Even if their signed descriptor is stale or confused, they are
    // safe only as disposable pre-write content and are never projected as
    // Verified unless the full transaction identity also matches.
    output.disposable_prewrite_target = true;
    output.valid_descriptor_count = descriptor_count;
    if (descriptor_count == 1U &&
        selected_descriptor.secure_version == app_description.secure_version) {
        output.descriptor = selected_descriptor;
        output.descriptor_present = true;
        output.image.software_version = selected_descriptor.software_version;
        memcpy(output.image.capability.product_id,
               selected_descriptor.product_id,
               sizeof(output.image.capability.product_id));
        output.image.capability.role = selected_descriptor.role;
        output.image.capability.reader_abi = selected_descriptor.reader_abi;
        output.image.capability.writer_schema =
            selected_descriptor.writer_schema;
        output.image.capability.readable_schema_mask =
            selected_descriptor.readable_schema_mask;
        output.image.capability.journal_abi =
            selected_descriptor.journal_abi;
        output.image.capability.authority_abi =
            selected_descriptor.authority_abi;
        output.image.capability.feature_mask =
            selected_descriptor.feature_mask;
        output.image.capability.verified_image_length =
            output.image.image_size;
    } else if (descriptor_count == 0U && legacy_software_version != 0) {
        output.image.software_version = legacy_software_version;
    } else {
        output.image.evidence_status = OtaImageEvidenceStatus::InvalidMetadata;
        return false;
    }
    output.image.evidence_status = OtaImageEvidenceStatus::Verified;
    return true;
}

bool hashActivePersistentRoot(
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blobs,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint8_t digest[32],
    size_t &length
) {
    length = 0;
    const size_t wipe_length = workspace == nullptr ? 0U
        : (workspace_capacity < kPersistentImageMaximumBytes
            ? workspace_capacity : kPersistentImageMaximumBytes);
    struct ScopedRootWorkspaceWipe {
        uint8_t *bytes;
        size_t length;
        ~ScopedRootWorkspaceWipe() {
            if (bytes != nullptr && length != 0) {
                CryptoProvider::secureZero(bytes, length);
            }
        }
    } wipe{workspace, wipe_length};
    if (digest != nullptr) CryptoProvider::secureZero(digest, 32);
    if (!atomic_store.loaded() || atomic_store.quarantined() ||
        workspace == nullptr || digest == nullptr || workspace_capacity <
            kPersistentImageMaximumBytes) {
        return false;
    }
    const bool read = blobs.readSlot(
        atomic_store.activeSlot(), workspace,
        kPersistentImageMaximumBytes, length);
    bool ok = read && length != 0 &&
        length <= kPersistentImageMaximumBytes;
    if (ok) {
        const ByteSpan span = {workspace, length};
        ok = CryptoProvider::sha256(&span, 1, digest) == CryptoStatus::Ok;
    }
    if (!ok) CryptoProvider::secureZero(digest, 32);
    return ok;
}

bool hashDecodedPersistentState(
    const PersistentState &state,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint8_t digest[32],
    size_t &length
) {
    length = 0;
    if (digest != nullptr) CryptoProvider::secureZero(digest, 32);
    if (workspace == nullptr || digest == nullptr ||
        workspace_capacity < kPersistentImageMaximumBytes) {
        return false;
    }
    struct ScopedStateImageWipe {
        uint8_t *bytes;
        size_t length;
        ~ScopedStateImageWipe() {
            if (bytes != nullptr && length != 0U) {
                CryptoProvider::secureZero(bytes, length);
            }
        }
    } wipe{workspace, kPersistentImageMaximumBytes};
    if (encodePersistentState(
            state, workspace, workspace_capacity, length) !=
            StateCodecStatus::Ok ||
        length != kLegacyPersistentV4EncodedBytes) {
        length = 0;
        return false;
    }
    const ByteSpan span = {workspace, length};
    if (CryptoProvider::sha256(&span, 1, digest) != CryptoStatus::Ok) {
        CryptoProvider::secureZero(digest, 32);
        length = 0;
        return false;
    }
    return true;
}

void populateProtectedObservation(
    const PersistentState &state,
    uint64_t generation,
    const uint8_t digest[32],
    OtaObservedProtectedState &output
) {
    memset(&output, 0, sizeof(output));
    output.status = OtaProtectedStateStatus::Loaded;
    output.board_identity_provisioned =
        state.provisioning.board_identity_provisioned;
    memcpy(output.board_id, state.provisioning.board_id.bytes,
           sizeof(output.board_id));
    output.active_generation = generation;
    memcpy(output.active_digest, digest, sizeof(output.active_digest));
    output.installed_software_version =
        state.provisioning.installed_software_version;
    output.minimum_secure_version = state.provisioning.minimum_secure_version;
    output.ota_pending_confirmation =
        state.provisioning.ota_pending_confirmation;
    output.ota_pending_partition = static_cast<OtaImageSlot>(
        state.provisioning.ota_pending_partition);
    output.ota_pending_software_version =
        state.provisioning.ota_pending_software_version;
    output.ota_pending_secure_version =
        state.provisioning.ota_pending_secure_version;
    memcpy(output.ota_pending_image_digest,
           state.provisioning.ota_pending_image_digest,
           sizeof(output.ota_pending_image_digest));
}

void verificationContext(
    const PersistentState &state,
    OtaPartition inactive,
    OtaVerificationContext &context
) {
    memset(&context, 0, sizeof(context));
    context.board_id = state.provisioning.board_id;
    memcpy(context.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(context.product_id.bytes));
    memcpy(context.ota_public_key, state.provisioning.ota_public_key,
           sizeof(context.ota_public_key));
    context.installed_software_version =
        state.provisioning.installed_software_version;
    context.minimum_secure_version = state.provisioning.minimum_secure_version;
    context.inactive_partition = inactive;
    context.ota_key_provisioned = state.provisioning.ota_key_provisioned;
}

bool descriptorMeetsV1Compatibility(
    const OtaImageDescriptor &descriptor,
    const OtaManifest &manifest
) {
    const uint32_t required_schemas =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    return descriptor.role == OtaImageRole::CompatibilityOperational &&
        descriptor.reader_abi >= kRangeLinkOtaReaderAbi &&
        descriptor.writer_schema == kPersistentSchemaVersionV4 &&
        (descriptor.readable_schema_mask & required_schemas) ==
            required_schemas &&
        descriptor.journal_abi == kRangeLinkOtaJournalAbi &&
        descriptor.authority_abi == kRangeLinkMigrationAuthorityAbi &&
        descriptor.feature_mask == 0 &&
        descriptor.software_version == manifest.software_version &&
        descriptor.secure_version == manifest.secure_version &&
        memcmp(descriptor.product_id, manifest.product_id.bytes,
               sizeof(descriptor.product_id)) == 0;
}

OtaImageContract imageContractFromEvidence(
    const FullImageEvidence &evidence
) {
    OtaImageContract contract = {};
    memcpy(contract.product_id, evidence.descriptor.product_id,
           sizeof(contract.product_id));
    contract.role = evidence.descriptor.role;
    contract.reader_abi = evidence.descriptor.reader_abi;
    contract.writer_schema = evidence.descriptor.writer_schema;
    contract.readable_schema_mask =
        evidence.descriptor.readable_schema_mask;
    contract.journal_abi = evidence.descriptor.journal_abi;
    contract.authority_abi = evidence.descriptor.authority_abi;
    contract.feature_mask = evidence.descriptor.feature_mask;
    contract.partition = evidence.image.partition;
    contract.image_size = evidence.image.image_size;
    contract.verified_image_length = evidence.image.image_size;
    contract.software_version = evidence.image.software_version;
    contract.secure_version = evidence.image.secure_version;
    memcpy(contract.image_digest, evidence.image.image_digest,
           sizeof(contract.image_digest));
    return contract;
}

} // namespace

V5ProtectedRootObservation::V5ProtectedRootObservation()
    : valid_(false), consumed_(false), issuer_(nullptr), issuer_serial_(0),
      phase_(MigrationPhase::Legacy),
      lifecycle_state_(
          MigrationLifecycleState::PristineCompatibilityBootstrap),
      authority_record_generation_(0), authority_image_sha256_{},
      board_id_{}, board_epoch_(0), capsule_{},
      protected_state_generation_(0), protected_state_digest_{} {}

V5ProtectedRootObservation::~V5ProtectedRootObservation() { clear(); }

void V5ProtectedRootObservation::clear() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

bool V5ProtectedRootObservation::valid() const {
    return valid_ && !consumed_ && issuer_ != nullptr && issuer_serial_ != 0;
}

bool platformMigrationRescueImageMatchesState(
    const MigrationRescueIdentity &expected,
    OtaPlatformImageState expected_state
) {
    const bool ota0 = expected.partition_type == kMigrationAppPartitionType &&
        expected.partition_subtype == kMigrationOta0PartitionSubtype &&
        expected.partition_address == kMigrationOta0PartitionAddress;
    const bool ota1 = expected.partition_type == kMigrationAppPartitionType &&
        expected.partition_subtype == kMigrationOta1PartitionSubtype &&
        expected.partition_address == kMigrationOta1PartitionAddress;
    if ((!ota0 && !ota1) ||
        expected.partition_size != kMigrationOperationalPartitionBytes ||
        expected.reader_abi < kMigrationV5ReaderAbi) {
        return false;
    }
    const esp_partition_t *partition = canonicalPartition(
        ota0 ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1);
    FullImageEvidence evidence = {};
    if (partition == nullptr ||
        !readFullImageEvidence(*partition, 0, evidence) ||
        !evidence.descriptor_present ||
        evidence.image.state != expected_state) {
        return false;
    }
    return evidence.descriptor.role == OtaImageRole::V5RescueMigrator &&
        evidence.descriptor.reader_abi == expected.reader_abi &&
        evidence.descriptor.writer_schema == kPersistentSchemaVersionV4 &&
        (evidence.descriptor.readable_schema_mask &
            (otaReadableSchemaBit(kPersistentSchemaVersionV3) |
             otaReadableSchemaBit(kPersistentSchemaVersionV4) |
             otaReadableSchemaBit(kOtaV5StateSchemaVersion))) ==
            (otaReadableSchemaBit(kPersistentSchemaVersionV3) |
             otaReadableSchemaBit(kPersistentSchemaVersionV4) |
             otaReadableSchemaBit(kOtaV5StateSchemaVersion)) &&
        evidence.descriptor.journal_abi == kRangeLinkOtaJournalAbi &&
        evidence.descriptor.authority_abi ==
            kRangeLinkMigrationAuthorityAbi &&
        evidence.descriptor.feature_mask == kV5Phase2FeatureMask &&
        memcmp(evidence.descriptor.product_id, kRangeLinkOtaProductId,
               sizeof(evidence.descriptor.product_id)) == 0 &&
        evidence.image.image_size == expected.image_length &&
        evidence.image.software_version == expected.software_version &&
        evidence.image.secure_version == expected.secure_version &&
        CryptoProvider::constantTimeEqual(
            evidence.image.image_digest, expected.image_sha256,
           sizeof(evidence.image.image_digest));
}

bool platformMigrationRescueImageMatches(
    const MigrationRescueIdentity &expected
) {
    return platformMigrationRescueImageMatchesState(
        expected, OtaPlatformImageState::Valid);
}

bool platformBuildRunningRescueCapability(
    const MigrationRescueIdentity &expected,
    OtaImageCapabilityBinding &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!platformMigrationRescueImageMatches(expected)) return false;
    memcpy(output.product_id, kRangeLinkOtaProductId,
           sizeof(output.product_id));
    output.role = OtaImageRole::V5RescueMigrator;
    output.reader_abi = expected.reader_abi;
    output.writer_schema = kPersistentSchemaVersionV4;
    output.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    output.journal_abi = kRangeLinkOtaJournalAbi;
    output.authority_abi = kRangeLinkMigrationAuthorityAbi;
    output.feature_mask = kV5Phase2FeatureMask;
    output.verified_image_length = expected.image_length;
    if (!otaImageCapabilityBindingValid(output)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }
    return true;
}

bool platformMigrationPrimaryImageMatches(
    const MigrationRescueIdentity &expected
) {
    const bool ota0 = expected.partition_type == kMigrationAppPartitionType &&
        expected.partition_subtype == kMigrationOta0PartitionSubtype &&
        expected.partition_address == kMigrationOta0PartitionAddress;
    const bool ota1 = expected.partition_type == kMigrationAppPartitionType &&
        expected.partition_subtype == kMigrationOta1PartitionSubtype &&
        expected.partition_address == kMigrationOta1PartitionAddress;
    if ((!ota0 && !ota1) ||
        expected.partition_size != kMigrationOperationalPartitionBytes ||
        expected.reader_abi < kRangeLinkOtaReaderAbi) {
        return false;
    }
    const esp_partition_t *partition = canonicalPartition(
        ota0 ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1);
    FullImageEvidence evidence = {};
    if (partition == nullptr ||
        !readFullImageEvidence(*partition, 0, evidence) ||
        !evidence.descriptor_present ||
        evidence.image.state != OtaPlatformImageState::Valid) {
        return false;
    }
    const uint32_t required_schemas =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    return evidence.descriptor.role ==
            OtaImageRole::CompatibilityOperational &&
        evidence.descriptor.reader_abi == expected.reader_abi &&
        evidence.descriptor.writer_schema == kPersistentSchemaVersionV4 &&
        (evidence.descriptor.readable_schema_mask & required_schemas) ==
            required_schemas &&
        evidence.descriptor.journal_abi == kRangeLinkOtaJournalAbi &&
        evidence.descriptor.authority_abi ==
            kRangeLinkMigrationAuthorityAbi &&
        evidence.descriptor.feature_mask == 0 &&
        memcmp(evidence.descriptor.product_id, kRangeLinkOtaProductId,
               sizeof(evidence.descriptor.product_id)) == 0 &&
        evidence.image.image_size == expected.image_length &&
        evidence.image.software_version == expected.software_version &&
        evidence.image.secure_version == expected.secure_version &&
        CryptoProvider::constantTimeEqual(
            evidence.image.image_digest, expected.image_sha256,
            sizeof(evidence.image.image_digest));
}

bool platformBuildParkedRescueImageEvidence(
    const MigrationRescueIdentity &primary,
    const MigrationRescueIdentity &rescue,
    PlatformParkedRescueImageEvidence &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    const bool primary_ota0 =
        primary.partition_type == kMigrationAppPartitionType &&
        primary.partition_subtype == kMigrationOta0PartitionSubtype &&
        primary.partition_address == kMigrationOta0PartitionAddress;
    const bool primary_ota1 =
        primary.partition_type == kMigrationAppPartitionType &&
        primary.partition_subtype == kMigrationOta1PartitionSubtype &&
        primary.partition_address == kMigrationOta1PartitionAddress;
    const bool rescue_ota0 =
        rescue.partition_type == kMigrationAppPartitionType &&
        rescue.partition_subtype == kMigrationOta0PartitionSubtype &&
        rescue.partition_address == kMigrationOta0PartitionAddress;
    const bool rescue_ota1 =
        rescue.partition_type == kMigrationAppPartitionType &&
        rescue.partition_subtype == kMigrationOta1PartitionSubtype &&
        rescue.partition_address == kMigrationOta1PartitionAddress;
    if ((!primary_ota0 && !primary_ota1) ||
        (!rescue_ota0 && !rescue_ota1) ||
        primary.partition_size != kMigrationOperationalPartitionBytes ||
        rescue.partition_size != kMigrationOperationalPartitionBytes ||
        primary.reader_abi < kRangeLinkOtaReaderAbi ||
        rescue.reader_abi < kMigrationV5ReaderAbi) {
        return false;
    }
    const esp_partition_t *primary_partition = canonicalPartition(
        primary_ota0 ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1);
    const esp_partition_t *rescue_partition = canonicalPartition(
        rescue_ota0 ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1);
    FullImageEvidence primary_evidence = {};
    FullImageEvidence rescue_evidence = {};
    if (primary_partition == nullptr || rescue_partition == nullptr ||
        !readFullImageEvidence(*primary_partition, 0, primary_evidence) ||
        !readFullImageEvidence(*rescue_partition, 0, rescue_evidence) ||
        !primary_evidence.descriptor_present ||
        !rescue_evidence.descriptor_present ||
        primary_evidence.image.state != OtaPlatformImageState::Valid ||
        rescue_evidence.image.state != OtaPlatformImageState::Valid) {
        CryptoProvider::secureZero(&primary_evidence,
                                   sizeof(primary_evidence));
        CryptoProvider::secureZero(&rescue_evidence,
                                   sizeof(rescue_evidence));
        return false;
    }
    const uint32_t primary_required =
        otaReadableSchemaBit(kPersistentSchemaVersionV3) |
        otaReadableSchemaBit(kPersistentSchemaVersionV4);
    const uint32_t rescue_required =
        primary_required | otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    const bool exact_primary =
        primary_evidence.descriptor.role ==
            OtaImageRole::CompatibilityOperational &&
        primary_evidence.descriptor.reader_abi == primary.reader_abi &&
        primary_evidence.descriptor.writer_schema ==
            kPersistentSchemaVersionV4 &&
        (primary_evidence.descriptor.readable_schema_mask &
            primary_required) == primary_required &&
        primary_evidence.descriptor.journal_abi ==
            kRangeLinkOtaJournalAbi &&
        primary_evidence.descriptor.authority_abi ==
            kRangeLinkMigrationAuthorityAbi &&
        primary_evidence.descriptor.feature_mask == 0 &&
        memcmp(primary_evidence.descriptor.product_id,
               kRangeLinkOtaProductId,
               sizeof(primary_evidence.descriptor.product_id)) == 0 &&
        primary_evidence.image.image_size == primary.image_length &&
        primary_evidence.image.software_version ==
            primary.software_version &&
        primary_evidence.image.secure_version == primary.secure_version &&
        CryptoProvider::constantTimeEqual(
            primary_evidence.image.image_digest, primary.image_sha256,
            sizeof(primary_evidence.image.image_digest));
    const bool exact_rescue =
        rescue_evidence.descriptor.role == OtaImageRole::V5RescueMigrator &&
        rescue_evidence.descriptor.reader_abi == rescue.reader_abi &&
        rescue_evidence.descriptor.writer_schema ==
            kPersistentSchemaVersionV4 &&
        (rescue_evidence.descriptor.readable_schema_mask &
            rescue_required) == rescue_required &&
        rescue_evidence.descriptor.journal_abi == kRangeLinkOtaJournalAbi &&
        rescue_evidence.descriptor.authority_abi ==
            kRangeLinkMigrationAuthorityAbi &&
        rescue_evidence.descriptor.feature_mask == kV5Phase2FeatureMask &&
        memcmp(rescue_evidence.descriptor.product_id,
               kRangeLinkOtaProductId,
               sizeof(rescue_evidence.descriptor.product_id)) == 0 &&
        rescue_evidence.image.image_size == rescue.image_length &&
        rescue_evidence.image.software_version == rescue.software_version &&
        rescue_evidence.image.secure_version == rescue.secure_version &&
        CryptoProvider::constantTimeEqual(
            rescue_evidence.image.image_digest, rescue.image_sha256,
            sizeof(rescue_evidence.image.image_digest));
    if (!exact_primary || !exact_rescue) {
        CryptoProvider::secureZero(&primary_evidence,
                                   sizeof(primary_evidence));
        CryptoProvider::secureZero(&rescue_evidence,
                                   sizeof(rescue_evidence));
        return false;
    }
    output.primary_partition = primary_evidence.image.partition;
    output.rescue_partition = rescue_evidence.image.partition;
    output.primary_capability = primary_evidence.image.capability;
    output.rescue_capability = rescue_evidence.image.capability;
    if (!otaImageCapabilityBindingValid(output.primary_capability) ||
        !otaImageCapabilityBindingValid(output.rescue_capability)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        CryptoProvider::secureZero(&primary_evidence,
                                   sizeof(primary_evidence));
        CryptoProvider::secureZero(&rescue_evidence,
                                   sizeof(rescue_evidence));
        return false;
    }
    output.valid = true;
    CryptoProvider::secureZero(&primary_evidence, sizeof(primary_evidence));
    CryptoProvider::secureZero(&rescue_evidence, sizeof(rescue_evidence));
    return true;
}

bool platformBuildConfirmedRescueIdentity(
    const OtaJournalRecord &confirmed_journal,
    MigrationRescueIdentity &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (confirmed_journal.phase != OtaJournalPhase::Confirmed ||
        !isCanonicalOtaPartition(
            confirmed_journal.transaction.target_partition)) {
        return false;
    }
    const OtaImageSlot slot =
        confirmed_journal.transaction.target_partition.slot;
    const esp_partition_t *partition = canonicalPartition(slot);
    FullImageEvidence evidence = {};
    if (partition == nullptr || !readFullImageEvidence(*partition, 0, evidence) ||
        !evidence.descriptor_present ||
        evidence.image.state != OtaPlatformImageState::Valid ||
        evidence.descriptor.role != OtaImageRole::V5RescueMigrator ||
        evidence.descriptor.reader_abi < kMigrationV5ReaderAbi ||
        evidence.descriptor.writer_schema != kPersistentSchemaVersionV4 ||
        (evidence.descriptor.readable_schema_mask &
            (otaReadableSchemaBit(kPersistentSchemaVersionV3) |
             otaReadableSchemaBit(kPersistentSchemaVersionV4) |
             otaReadableSchemaBit(kOtaV5StateSchemaVersion))) !=
            (otaReadableSchemaBit(kPersistentSchemaVersionV3) |
             otaReadableSchemaBit(kPersistentSchemaVersionV4) |
             otaReadableSchemaBit(kOtaV5StateSchemaVersion)) ||
        evidence.descriptor.journal_abi != kRangeLinkOtaJournalAbi ||
        evidence.descriptor.authority_abi !=
            kRangeLinkMigrationAuthorityAbi ||
        evidence.descriptor.feature_mask != kV5Phase2FeatureMask ||
        memcmp(evidence.descriptor.product_id, kRangeLinkOtaProductId,
               sizeof(evidence.descriptor.product_id)) != 0 ||
        evidence.image.image_size !=
            confirmed_journal.transaction.target_image_size ||
        evidence.image.software_version !=
            confirmed_journal.transaction.target_software_version ||
        evidence.image.secure_version !=
            confirmed_journal.transaction.target_secure_version ||
        !CryptoProvider::constantTimeEqual(
            evidence.image.image_digest,
            confirmed_journal.transaction.target_image_digest,
            sizeof(evidence.image.image_digest))) {
        return false;
    }
    output.partition_type = kMigrationAppPartitionType;
    output.partition_subtype = slot == OtaImageSlot::Ota0
        ? kMigrationOta0PartitionSubtype : kMigrationOta1PartitionSubtype;
    output.reader_abi = evidence.descriptor.reader_abi;
    output.partition_address = evidence.image.partition.address;
    output.partition_size = evidence.image.partition.size;
    output.image_length = evidence.image.image_size;
    output.secure_version = evidence.image.secure_version;
    output.software_version = evidence.image.software_version;
    memcpy(output.image_sha256, evidence.image.image_digest,
           sizeof(output.image_sha256));
    return true;
}

bool platformBuildV5OperationalBootObservation(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    OtaJournalQuality journal_quality,
    const PersistentState &decoded_state,
    uint64_t boot_session_nonce,
    OtaLocalHealth local_health,
    uint8_t *workspace,
    size_t workspace_capacity,
    OtaBootObservation &output
) {
    memset(&output, 0, sizeof(output));
    output.status = OtaObservationStatus::Incomplete;
    output.journal_quality = journal_quality;
    output.local_health = local_health;
    output.current_boot_session_nonce = boot_session_nonce;
    output.hardware_secure_floor = esp_efuse_read_secure_version();
    output.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    if ((authority.phase != MigrationPhase::CutoverArmed &&
         authority.phase != MigrationPhase::Active) ||
        validateOtaJournalRecord(journal) != OtaJournalStatus::Ok ||
        (journal_quality != OtaJournalQuality::Clean &&
         journal_quality != OtaJournalQuality::RecoveredCorruptPeer) ||
        boot_session_nonce == 0 || workspace == nullptr ||
        workspace_capacity < kPersistentImageMaximumBytes ||
        decoded_state.board_epoch != authority.board_epoch ||
        !decoded_state.provisioning.board_identity_provisioned ||
        !CryptoProvider::constantTimeEqual(
            decoded_state.provisioning.board_id.bytes, authority.board_id,
            sizeof(authority.board_id)) ||
        output.hardware_secure_floor == 0 ||
        output.hardware_secure_floor !=
            authority.secure_floor.observed_hardware_secure_floor) {
        return false;
    }
    const esp_partition_t *ota0 = canonicalPartition(OtaImageSlot::Ota0);
    const esp_partition_t *ota1 = canonicalPartition(OtaImageSlot::Ota1);
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *boot = esp_ota_get_boot_partition();
    if (ota0 == nullptr || ota1 == nullptr ||
        !canonicalOtaPartitionIdentity(
            OtaImageSlot::Ota0, output.canonical_ota0) ||
        !canonicalOtaPartitionIdentity(
            OtaImageSlot::Ota1, output.canonical_ota1) ||
        !partitionIdentity(running, output.running_partition) ||
        !partitionIdentity(boot, output.boot_partition) ||
        !otaPartitionIdentityEqual(
            output.running_partition, output.boot_partition)) {
        return false;
    }

    const size_t image_workspace_capacity =
        kPartitionReadChunkBytes + kDescriptorOverlapBytes;
    FullImageEvidence evidence[2] = {};
    if (!readFullImageEvidence(
            *ota0, 0, evidence[0], workspace,
            image_workspace_capacity) ||
        !readFullImageEvidence(
            *ota1, 0, evidence[1], workspace,
            image_workspace_capacity) ||
        !evidence[0].descriptor_present ||
        !evidence[1].descriptor_present) {
        return false;
    }
    const size_t running_index = output.running_partition.slot ==
            OtaImageSlot::Ota0 ? 0U : 1U;
    OtaImageDescriptor compiled = {};
    if (decodeOtaImageDescriptor(
            compiledOtaImageDescriptorBytes(), kOtaImageDescriptorBytes,
            compiled) != OtaImageDescriptorStatus::Ok ||
        !otaImageDescriptorsEqual(
            evidence[running_index].descriptor, compiled) ||
        compiled.role != OtaImageRole::V5Operational) {
        return false;
    }
    output.running_image = evidence[running_index].image;
    output.running_state = output.running_image.state;

    const auto descriptorProfile = [](
        const OtaImageDescriptor &descriptor,
        OtaImageRole role,
        uint16_t expected_reader
    ) {
        const uint32_t required = role == OtaImageRole::V5RescueMigrator
            ? otaReadableSchemaBit(kPersistentSchemaVersionV3) |
                otaReadableSchemaBit(kPersistentSchemaVersionV4) |
                otaReadableSchemaBit(kOtaV5StateSchemaVersion)
            : otaReadableSchemaBit(kOtaV5StateSchemaVersion);
        return descriptor.role == role &&
            descriptor.reader_abi == expected_reader &&
            descriptor.writer_schema ==
                (role == OtaImageRole::V5Operational
                    ? kOtaV5StateSchemaVersion
                    : kPersistentSchemaVersionV4) &&
            (descriptor.readable_schema_mask & required) == required &&
            descriptor.journal_abi == kRangeLinkOtaJournalAbi &&
            descriptor.authority_abi == kRangeLinkMigrationAuthorityAbi &&
            descriptor.feature_mask == kV5Phase2FeatureMask &&
            memcmp(descriptor.product_id, kRangeLinkOtaProductId,
                   sizeof(descriptor.product_id)) == 0;
    };
    const auto migrationImageMatches = [&descriptorProfile](
        const FullImageEvidence &observed,
        const MigrationRescueIdentity &expected,
        OtaImageRole role
    ) {
        OtaPartitionIdentity partition = {};
        if (expected.partition_type != kMigrationAppPartitionType ||
            (expected.partition_subtype != kMigrationOta0PartitionSubtype &&
             expected.partition_subtype != kMigrationOta1PartitionSubtype)) {
            return false;
        }
        partition.slot = expected.partition_subtype ==
                kMigrationOta0PartitionSubtype
            ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
        partition.address = expected.partition_address;
        partition.size = expected.partition_size;
        return observed.image.evidence_status ==
                OtaImageEvidenceStatus::Verified &&
            observed.image.state == OtaPlatformImageState::Valid &&
            descriptorProfile(
                observed.descriptor, role, expected.reader_abi) &&
            otaPartitionIdentityEqual(observed.image.partition, partition) &&
            observed.image.image_size == expected.image_length &&
            observed.image.software_version == expected.software_version &&
            observed.image.secure_version == expected.secure_version &&
            CryptoProvider::constantTimeEqual(
                observed.image.image_digest, expected.image_sha256,
                sizeof(expected.image_sha256));
    };
    const auto transactionImageMatches = [&descriptorProfile](
        const FullImageEvidence &observed,
        const OtaPartitionIdentity &partition,
        uint32_t image_size,
        uint64_t software_version,
        uint32_t secure_version,
        const uint8_t digest[32],
        OtaImageRole role,
        uint16_t reader_abi
    ) {
        return observed.image.evidence_status ==
                OtaImageEvidenceStatus::Verified &&
            observed.image.state != OtaPlatformImageState::Unknown &&
            descriptorProfile(observed.descriptor, role, reader_abi) &&
            otaPartitionIdentityEqual(observed.image.partition, partition) &&
            observed.image.image_size == image_size &&
            observed.image.software_version == software_version &&
            observed.image.secure_version == secure_version &&
            CryptoProvider::constantTimeEqual(
                observed.image.image_digest, digest, 32);
    };

    bool physical_exact = false;
    if (authority.phase == MigrationPhase::Active &&
        journal.phase == OtaJournalPhase::None) {
        const size_t primary_index = authority.primary_image.partition_subtype ==
                kMigrationOta0PartitionSubtype ? 0U : 1U;
        const size_t rescue_index = authority.rescue.partition_subtype ==
                kMigrationOta0PartitionSubtype ? 0U : 1U;
        physical_exact = primary_index != rescue_index &&
            running_index == primary_index &&
            migrationImageMatches(
                evidence[primary_index], authority.primary_image,
                OtaImageRole::V5Operational) &&
            migrationImageMatches(
                evidence[rescue_index], authority.rescue,
                OtaImageRole::V5RescueMigrator);
        output.source.evidence_status = OtaImageEvidenceStatus::Unavailable;
        output.target.evidence_status = OtaImageEvidenceStatus::Unavailable;
    } else {
        const OtaJournalTransaction &tx = journal.transaction;
        if (journal.phase == OtaJournalPhase::None ||
            !isCanonicalOtaPartition(tx.source_partition) ||
            !isCanonicalOtaPartition(tx.target_partition) ||
            tx.source_partition.slot == tx.target_partition.slot) {
            return false;
        }
        const size_t source_index = tx.source_partition.slot ==
                OtaImageSlot::Ota0 ? 0U : 1U;
        const size_t target_index = tx.target_partition.slot ==
                OtaImageSlot::Ota0 ? 0U : 1U;
        output.source = evidence[source_index].image;
        output.target = evidence[target_index].image;
        const bool running_matches_transaction =
            tx.kind == OtaTransactionKind::RescueToOperational
                ? running_index == target_index
                : tx.kind == OtaTransactionKind::OperationalUpdate &&
                    (running_index == source_index ||
                     running_index == target_index);
        physical_exact = running_matches_transaction &&
            transactionImageMatches(
                evidence[source_index], tx.source_partition,
                tx.source_image_size, tx.source_software_version,
                tx.source_secure_version, tx.source_image_digest,
                tx.source_capability.role,
                tx.source_capability.reader_abi) &&
            transactionImageMatches(
                evidence[target_index], tx.target_partition,
                tx.target_image_size, tx.target_software_version,
                tx.target_secure_version, tx.target_image_digest,
                tx.target_capability.role,
                tx.target_capability.reader_abi);
    }
    if (!physical_exact) return false;

    uint8_t root_digest[32] = {};
    size_t root_length = 0;
    if (!hashDecodedPersistentState(
            decoded_state, workspace, workspace_capacity, root_digest,
            root_length) || root_length != kLegacyPersistentV4EncodedBytes) {
        CryptoProvider::secureZero(root_digest, sizeof(root_digest));
        return false;
    }
    populateProtectedObservation(
        decoded_state, decoded_state.storage_generation, root_digest,
        output.protected_state);
    CryptoProvider::secureZero(root_digest, sizeof(root_digest));
    output.status = OtaObservationStatus::Complete;
    return true;
}

EspOtaCoordinatorPlatform::EspOtaCoordinatorPlatform()
    : state_(nullptr), atomic_store_(nullptr), state_blobs_(nullptr),
      scratch_lease_(nullptr), v5_protected_root_mode_(false),
      v5_protected_state_generation_(0), v5_protected_state_digest_{},
      cached_images_{}, cached_descriptors_{},
      compiled_descriptor_{},
      cached_descriptor_present_{}, cached_disposable_prewrite_target_{},
      image_evidence_attempted_{}, image_evidence_valid_{},
      full_image_verification_count_(0),
      running_contract_{},
      running_board_id_{}, running_contract_verified_(false),
      image_read_workspace_(nullptr), image_read_workspace_capacity_(0),
      image_read_workspace_borrowed_(nullptr),
      status_(PlatformOtaStatus::Idle), ready_(false) {}

bool EspOtaCoordinatorPlatform::bindImageReadWorkspace(
    uint8_t *workspace,
    size_t capacity,
    bool *exclusive_borrowed
) {
    const size_t required = kPartitionReadChunkBytes +
        kDescriptorOverlapBytes;
    if (ready_ || image_read_workspace_ != nullptr || workspace == nullptr ||
        capacity < required || exclusive_borrowed == nullptr ||
        *exclusive_borrowed) {
        return false;
    }
    *exclusive_borrowed = true;
    image_read_workspace_ = workspace;
    image_read_workspace_capacity_ = capacity;
    image_read_workspace_borrowed_ = exclusive_borrowed;
    CryptoProvider::secureZero(image_read_workspace_, required);
    return true;
}

bool EspOtaCoordinatorPlatform::begin(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &state_blobs,
    AtomicPersistentStore::ScratchLease &scratch_lease
) {
    const bool compiled_contract_valid = decodeOtaImageDescriptor(
            compiledOtaImageDescriptorBytes(), kOtaImageDescriptorBytes,
            compiled_descriptor_) == OtaImageDescriptorStatus::Ok &&
        memcmp(compiled_descriptor_.product_id, kRangeLinkOtaProductId,
               sizeof(compiled_descriptor_.product_id)) == 0;
    state_ = &state;
    atomic_store_ = &atomic_store;
    state_blobs_ = &state_blobs;
    scratch_lease_ = &scratch_lease;
    v5_protected_root_mode_ = false;
    v5_protected_state_generation_ = 0;
    CryptoProvider::secureZero(
        v5_protected_state_digest_, sizeof(v5_protected_state_digest_));
    memset(cached_images_, 0, sizeof(cached_images_));
    memset(cached_descriptors_, 0, sizeof(cached_descriptors_));
    memset(cached_descriptor_present_, 0,
           sizeof(cached_descriptor_present_));
    memset(cached_disposable_prewrite_target_, 0,
           sizeof(cached_disposable_prewrite_target_));
    memset(image_evidence_attempted_, 0,
           sizeof(image_evidence_attempted_));
    memset(image_evidence_valid_, 0, sizeof(image_evidence_valid_));
    full_image_verification_count_ = 0;
    ready_ = compiled_contract_valid && atomic_store.loaded() &&
        !atomic_store.quarantined() &&
        atomic_store.ownsScratchLease(scratch_lease) &&
        scratch_lease.valid() && scratch_lease.data() != nullptr &&
        scratch_lease.capacity() >=
            kPersistentImageMaximumBytes;
    status_ = ready_ ? PlatformOtaStatus::Ok
        : !compiled_contract_valid ? PlatformOtaStatus::DescriptorMismatch
                                   : PlatformOtaStatus::ResourceLimit;
    if (!ready_) {
        state_ = nullptr;
        atomic_store_ = nullptr;
        state_blobs_ = nullptr;
        scratch_lease_ = nullptr;
    }
    return ready_;
}

bool EspOtaCoordinatorPlatform::beginV5Maintenance(
    PersistentState &state,
    V5ProtectedRootObservation &protected_root,
    AtomicPersistentStore::ScratchLease &scratch_lease
) {
    const bool compiled_contract_valid = decodeOtaImageDescriptor(
            compiledOtaImageDescriptorBytes(), kOtaImageDescriptorBytes,
            compiled_descriptor_) == OtaImageDescriptorStatus::Ok &&
        memcmp(compiled_descriptor_.product_id, kRangeLinkOtaProductId,
               sizeof(compiled_descriptor_.product_id)) == 0 &&
        compiled_descriptor_.role == OtaImageRole::V5RescueMigrator;
    const bool opaque_consumed = protected_root.valid() &&
        protected_root.issuer_ != nullptr &&
        protected_root.issuer_->consumeV5ProtectedRootObservation(
            protected_root);
    uint8_t decoded_digest[32] = {};
    size_t decoded_length = 0;
    const bool decoded_exact = opaque_consumed &&
        protected_root.phase_ == MigrationPhase::CutoverArmed &&
        protected_root.lifecycle_state_ ==
            MigrationLifecycleState::LegacyForbidden &&
        state.board_epoch == protected_root.board_epoch_ &&
        state.storage_generation ==
            protected_root.protected_state_generation_ &&
        state.provisioning.board_identity_provisioned &&
        memcmp(state.provisioning.board_id.bytes,
               protected_root.board_id_,
               sizeof(protected_root.board_id_)) == 0 &&
        hashDecodedPersistentState(
            state, scratch_lease.data(), scratch_lease.capacity(),
            decoded_digest, decoded_length) &&
        CryptoProvider::constantTimeEqual(
            decoded_digest, protected_root.protected_state_digest_,
            sizeof(decoded_digest));
    CryptoProvider::secureZero(decoded_digest, sizeof(decoded_digest));

    state_ = decoded_exact ? &state : nullptr;
    atomic_store_ = nullptr;
    state_blobs_ = nullptr;
    scratch_lease_ = decoded_exact ? &scratch_lease : nullptr;
    v5_protected_root_mode_ = decoded_exact;
    v5_protected_state_generation_ = decoded_exact
        ? protected_root.protected_state_generation_ : 0;
    CryptoProvider::secureZero(
        v5_protected_state_digest_, sizeof(v5_protected_state_digest_));
    if (decoded_exact) {
        memcpy(v5_protected_state_digest_,
               protected_root.protected_state_digest_,
               sizeof(v5_protected_state_digest_));
    }
    protected_root.clear();
    memset(cached_images_, 0, sizeof(cached_images_));
    memset(cached_descriptors_, 0, sizeof(cached_descriptors_));
    memset(cached_descriptor_present_, 0,
           sizeof(cached_descriptor_present_));
    memset(cached_disposable_prewrite_target_, 0,
           sizeof(cached_disposable_prewrite_target_));
    memset(image_evidence_attempted_, 0,
           sizeof(image_evidence_attempted_));
    memset(image_evidence_valid_, 0, sizeof(image_evidence_valid_));
    full_image_verification_count_ = 0;
    ready_ = compiled_contract_valid && decoded_exact &&
        scratch_lease.valid() && scratch_lease.data() != nullptr &&
        scratch_lease.capacity() >= kPersistentImageMaximumBytes;
    status_ = ready_ ? PlatformOtaStatus::Ok
        : !compiled_contract_valid ? PlatformOtaStatus::DescriptorMismatch
                                   : PlatformOtaStatus::InvalidState;
    if (!ready_) {
        state_ = nullptr;
        scratch_lease_ = nullptr;
        v5_protected_root_mode_ = false;
        v5_protected_state_generation_ = 0;
        CryptoProvider::secureZero(
            v5_protected_state_digest_,
            sizeof(v5_protected_state_digest_));
    }
    return ready_;
}

void EspOtaCoordinatorPlatform::endScratchSession() {
    // Every pointer in this group is borrowed for the same synchronous
    // session. Detaching only the lease would leave reboot cleanup able to
    // dereference an expired PersistentState after the caller ends the session.
    state_ = nullptr;
    atomic_store_ = nullptr;
    state_blobs_ = nullptr;
    scratch_lease_ = nullptr;
    v5_protected_root_mode_ = false;
    v5_protected_state_generation_ = 0;
    CryptoProvider::secureZero(
        v5_protected_state_digest_, sizeof(v5_protected_state_digest_));
    if (image_read_workspace_ != nullptr) {
        const size_t required = kPartitionReadChunkBytes +
            kDescriptorOverlapBytes;
        CryptoProvider::secureZero(
            image_read_workspace_,
            image_read_workspace_capacity_ < required
                ? image_read_workspace_capacity_ : required);
    }
    if (image_read_workspace_borrowed_ != nullptr) {
        *image_read_workspace_borrowed_ = false;
    }
    image_read_workspace_ = nullptr;
    image_read_workspace_capacity_ = 0;
    image_read_workspace_borrowed_ = nullptr;
    ready_ = false;
}

bool EspOtaCoordinatorPlatform::buildObservation(
    const OtaJournalRecord &journal,
    OtaJournalQuality journal_quality,
    OtaLocalHealth local_health,
    OtaBootObservation &output,
    const OtaPartitionIdentity *idle_source_partition,
    const OtaPartitionIdentity *idle_target_partition
) {
    memset(&output, 0, sizeof(output));
    output.status = OtaObservationStatus::Incomplete;
    output.journal_quality = journal_quality;
    output.local_health = local_health;
    // Read on every fresh observation. This value is an independent hardware
    // anti-rollback fact; protected-state minimum_secure_version is not a
    // substitute and is never used to infer it.
    output.hardware_secure_floor = esp_efuse_read_secure_version();
    output.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    if (!ready_ || state_ == nullptr || scratch_lease_ == nullptr ||
        (!v5_protected_root_mode_ &&
         (atomic_store_ == nullptr || state_blobs_ == nullptr)) ||
        !scratch_lease_->valid()) {
        status_ = PlatformOtaStatus::InvalidState;
        return false;
    }
    if (!canonicalOtaPartitionIdentity(
            OtaImageSlot::Ota0, output.canonical_ota0) ||
        !canonicalOtaPartitionIdentity(
            OtaImageSlot::Ota1, output.canonical_ota1)) {
        status_ = PlatformOtaStatus::PartitionMismatch;
        return false;
    }
    const esp_partition_t *ota0 = canonicalPartition(OtaImageSlot::Ota0);
    const esp_partition_t *ota1 = canonicalPartition(OtaImageSlot::Ota1);
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *boot = esp_ota_get_boot_partition();
    if (ota0 == nullptr || ota1 == nullptr ||
        !partitionIdentity(running, output.running_partition) ||
        !partitionIdentity(boot, output.boot_partition)) {
        status_ = PlatformOtaStatus::PartitionMismatch;
        return false;
    }

    FullImageEvidence evidence[2] = {};
    const uint64_t fallback_version =
        state_->provisioning.installed_software_version;
    const esp_partition_t *partitions[2] = {ota0, ota1};
    bool evidence_ok[2] = {};
    for (size_t index = 0; index < 2; ++index) {
        if (!image_evidence_attempted_[index]) {
            ++full_image_verification_count_;
            image_evidence_attempted_[index] = true;
            FullImageEvidence observed = {};
            image_evidence_valid_[index] = readFullImageEvidence(
                *partitions[index],
                output.running_partition.slot ==
                        (index == 0U ? OtaImageSlot::Ota0
                                     : OtaImageSlot::Ota1)
                    ? fallback_version : 0,
                observed, image_read_workspace_,
                image_read_workspace_capacity_);
            // Retain only the typed observation, including the narrowly
            // classified ESP_ERR_IMAGE_INVALID result.  Failed image bytes or
            // partially parsed descriptor fields are never retained.
            cached_images_[index] = observed.image;
            cached_descriptors_[index] = observed.descriptor;
            cached_descriptor_present_[index] =
                observed.descriptor_present;
            cached_disposable_prewrite_target_[index] =
                observed.disposable_prewrite_target;
            CryptoProvider::secureZero(&observed, sizeof(observed));
        }
        evidence_ok[index] = image_evidence_valid_[index];
        // App partition bytes are immutable during the exclusive boot guard.
        // Only otadata state can change between one-mutation observations.
        // Flash installers run under a separate maintenance lease and must
        // construct a new platform session, which invalidates this cache.
        OtaPlatformImageState fresh_state = OtaPlatformImageState::Unknown;
        if (!observeImageState(*partitions[index], fresh_state)) {
            evidence_ok[index] = false;
            evidence[index].image = cached_images_[index];
            evidence[index].image.evidence_status =
                OtaImageEvidenceStatus::ReadFailure;
            evidence[index].image.state = OtaPlatformImageState::Unknown;
            continue;
        }
        cached_images_[index].state = fresh_state;
        evidence[index].image = cached_images_[index];
        evidence[index].descriptor = cached_descriptors_[index];
        evidence[index].descriptor_present =
            cached_descriptor_present_[index];
        evidence[index].disposable_prewrite_target =
            cached_disposable_prewrite_target_[index];
    }
    const bool ota0_ok = evidence_ok[0];
    const bool ota1_ok = evidence_ok[1];
    const size_t running_index = output.running_partition.slot ==
            OtaImageSlot::Ota0 ? 0U : 1U;
    if ((running_index == 0U && !ota0_ok) ||
        (running_index == 1U && !ota1_ok)) {
        status_ = PlatformOtaStatus::ObservationFailure;
        return false;
    }
    output.running_image = evidence[running_index].image;
    output.running_state = output.running_image.state;
    // The running signed image must carry the exact profile this binary was
    // compiled to implement. A generic decodable descriptor is insufficient:
    // it could relabel rescue code or claim unsupported schema/ABI features.
    if (!evidence[running_index].descriptor_present ||
        !otaImageDescriptorsEqual(evidence[running_index].descriptor,
                                  compiled_descriptor_)) {
        status_ = PlatformOtaStatus::DescriptorMismatch;
        return false;
    }

    uint8_t root_digest[32] = {};
    size_t root_length = 0;
    const bool protected_root_exact = v5_protected_root_mode_
        ? v5MaintenanceProtectedRootAccessAllowed(
              V5MaintenanceProtectedRootAccess::Observe) &&
            state_->storage_generation == v5_protected_state_generation_ &&
            hashDecodedPersistentState(
                *state_, scratch_lease_->data(), scratch_lease_->capacity(),
                root_digest, root_length) &&
            CryptoProvider::constantTimeEqual(
                root_digest, v5_protected_state_digest_,
                sizeof(root_digest))
        : hashActivePersistentRoot(
            *atomic_store_, *state_blobs_, scratch_lease_->data(),
            scratch_lease_->capacity(), root_digest, root_length);
    if (!protected_root_exact) {
        output.protected_state.status = OtaProtectedStateStatus::IoFailure;
        status_ = PlatformOtaStatus::ObservationFailure;
        return false;
    }
    populateProtectedObservation(
        *state_, v5_protected_root_mode_
            ? v5_protected_state_generation_ : state_->storage_generation,
        root_digest,
        output.protected_state);
    CryptoProvider::secureZero(root_digest, sizeof(root_digest));

    const bool explicit_idle_pair = idle_source_partition != nullptr &&
        idle_target_partition != nullptr;
    if ((idle_source_partition == nullptr) !=
            (idle_target_partition == nullptr)) {
        status_ = PlatformOtaStatus::InvalidState;
        return false;
    }
    const bool initial_bridge_pair = journal.phase == OtaJournalPhase::None &&
        !explicit_idle_pair &&
        output.protected_state.ota_pending_confirmation &&
        output.protected_state.ota_pending_partition ==
            output.running_partition.slot;
    if (journal.phase != OtaJournalPhase::None || explicit_idle_pair ||
        initial_bridge_pair) {
        // A journal-less compatibility bridge still needs both exact signed
        // images.  Its running pending/confirmed image is the target and the
        // inactive, previously installed compatibility image is the source;
        // no transaction kind or source digest is invented from v4 state.
        OtaPartitionIdentity source_identity = {};
        OtaPartitionIdentity target_identity = {};
        if (journal.phase != OtaJournalPhase::None) {
            source_identity = journal.transaction.source_partition;
            target_identity = journal.transaction.target_partition;
        } else if (explicit_idle_pair) {
            source_identity = *idle_source_partition;
            target_identity = *idle_target_partition;
        } else {
            target_identity = output.running_partition;
            source_identity = target_identity.slot == OtaImageSlot::Ota0
                ? output.canonical_ota1 : output.canonical_ota0;
        }
        if (!isCanonicalOtaPartition(source_identity) ||
            !isCanonicalOtaPartition(target_identity) ||
            source_identity.slot == target_identity.slot) {
            status_ = PlatformOtaStatus::PartitionMismatch;
            return false;
        }
        const size_t source_index = source_identity.slot ==
                OtaImageSlot::Ota0 ? 0U : 1U;
        const size_t target_index = target_identity.slot ==
                OtaImageSlot::Ota0 ? 0U : 1U;
        const bool v5_incomplete_target_phase =
            v5_protected_root_mode_ &&
            (journal.phase == OtaJournalPhase::TargetWriteIntent ||
             journal.phase ==
                OtaJournalPhase::RescueRecoveryMaintenance);
        const bool role1_validation_write_intent =
            !v5_protected_root_mode_ &&
            journal.phase ==
                OtaJournalPhase::RescueValidationTargetWriteIntent;
        if (!v5_incomplete_target_phase &&
            !role1_validation_write_intent) {
            // Journal-less bridges and every ordinary phase retain the
            // original both-full-exact observation requirement. Role 3 uses
            // its separate fresh platform observation function.
            if (!ota0_ok || !ota1_ok) {
                status_ = PlatformOtaStatus::ObservationFailure;
                return false;
            }
            output.source = evidence[source_index].image;
            output.target = evidence[target_index].image;
        } else {
            const OtaJournalTransaction &transaction = journal.transaction;
            const bool source_full_exact = evidence_ok[source_index] &&
                evidence[source_index].image.state ==
                    OtaPlatformImageState::Valid &&
                transactionImageExact(
                    evidence[source_index], transaction.source_partition,
                    transaction.source_image_size,
                    transaction.source_image_digest,
                    transaction.source_software_version,
                    transaction.source_secure_version,
                    transaction.source_capability);
            const bool target_full_exact = evidence_ok[target_index] &&
                transactionImageExact(
                    evidence[target_index], transaction.target_partition,
                    transaction.target_image_size,
                    transaction.target_image_digest,
                    transaction.target_software_version,
                    transaction.target_secure_version,
                    transaction.target_capability);
            const bool running_is_source = otaPartitionIdentityEqual(
                output.running_partition, source_identity);
            const bool boot_is_source = otaPartitionIdentityEqual(
                output.boot_partition, source_identity);
            const bool target_is_running = otaPartitionIdentityEqual(
                output.running_partition, target_identity);
            const bool target_is_boot = otaPartitionIdentityEqual(
                output.boot_partition, target_identity);
            const OtaPlatformImageState target_state =
                evidence[target_index].image.state;
            const bool target_state_permits_full_evidence =
                target_state == OtaPlatformImageState::Invalid ||
                target_state == OtaPlatformImageState::Aborted;
            if (!source_full_exact || !running_is_source ||
                !boot_is_source || target_is_running || target_is_boot) {
                status_ = PlatformOtaStatus::ObservationFailure;
                return false;
            }
            output.source = evidence[source_index].image;
            const PlatformOtaTargetEvidenceClass target_evidence_class =
                targetEvidenceClass(
                    evidence[target_index], evidence_ok[target_index]);
            bool disposable_projection_allowed = false;
            if (role1_validation_write_intent) {
                const PlatformRole1RescueValidationIncompleteTargetFacts facts = {
                    false,
                    journal.phase,
                    journal.transaction.kind,
                    source_full_exact,
                    running_is_source,
                    boot_is_source,
                    target_is_running,
                    target_is_boot,
                    target_evidence_class,
                    target_state,
                };
                disposable_projection_allowed =
                    platformAllowsRole1RescueValidationIncompleteTarget(facts);
            } else {
                const PlatformV5IncompleteTargetFacts facts = {
                    true,
                    journal.phase,
                    source_full_exact,
                    running_is_source,
                    boot_is_source,
                    target_is_running,
                    target_is_boot,
                    target_evidence_class,
                    target_state,
                };
                disposable_projection_allowed =
                    platformAllowsV5MaintenanceIncompleteTarget(facts);
            }
            const bool write_intent_requires_disposable_projection =
                journal.phase == OtaJournalPhase::TargetWriteIntent ||
                role1_validation_write_intent;
            if (!write_intent_requires_disposable_projection &&
                target_full_exact) {
                if (!target_state_permits_full_evidence) {
                    status_ = PlatformOtaStatus::ObservationFailure;
                    return false;
                }
                output.target = evidence[target_index].image;
            } else {
                if (!disposable_projection_allowed ||
                    !otaPartitionIdentityEqual(
                        evidence[target_index].image.partition,
                        target_identity)) {
                    // A signed but different descriptor/image, a selected or
                    // pending target, and unknown IO/resource/hash failures
                    // all remain hard observation failures.
                    status_ = PlatformOtaStatus::ObservationFailure;
                    return false;
                }
                // Never synthesize a verified target from journal fields. An
                // exact image present after a write-intent reboot is also
                // reduced to rewrite-only evidence: the reboot revoked the
                // one-shot permit and no receipt/selection authority exists.
                memset(&output.target, 0, sizeof(output.target));
                output.target.evidence_status =
                    OtaImageEvidenceStatus::Unavailable;
                output.target.partition = target_identity;
                output.target.state = target_state;
            }
        }
    } else {
        output.source.evidence_status = OtaImageEvidenceStatus::Unavailable;
        output.target.evidence_status = OtaImageEvidenceStatus::Unavailable;
    }

    memset(&running_contract_, 0, sizeof(running_contract_));
    CryptoProvider::secureZero(running_board_id_, sizeof(running_board_id_));
    running_contract_verified_ = false;
    running_contract_ = imageContractFromEvidence(evidence[running_index]);
    memcpy(running_board_id_, state_->provisioning.board_id.bytes,
           sizeof(running_board_id_));
    running_contract_verified_ =
        state_->provisioning.board_identity_provisioned;
    output.status = OtaObservationStatus::Complete;
    status_ = PlatformOtaStatus::Ok;
    return true;
}

bool EspOtaCoordinatorPlatform::runningImageEvidence(
    VerifiedOtaSourceImageEvidence &output
) const {
    output = VerifiedOtaSourceImageEvidence();
    if (!ready_ || !running_contract_verified_ ||
        running_contract_.image_size == 0) return false;
    output.valid_ = true;
    memcpy(output.board_id_, running_board_id_, sizeof(output.board_id_));
    output.contract_ = running_contract_;
    return true;
}

size_t EspOtaCoordinatorPlatform::fullImageVerificationCount() const {
    return full_image_verification_count_;
}

bool EspOtaCoordinatorPlatform::normalizeFactoryUndefinedRunningImage(
    const HardwareSecurityStatus &hardware,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    uint32_t &unchanged_hardware_floor
) {
    unchanged_hardware_floor = 0;
    if (!ready_ || decideFactoryOtaNormalization(
            hardware, journal, observation) !=
            FactoryOtaNormalizationDecision::AuthorizeMarkValid) {
        status_ = PlatformOtaStatus::InvalidState;
        return false;
    }
    const esp_partition_t *const running = esp_ota_get_running_partition();
    const esp_partition_t *const boot = esp_ota_get_boot_partition();
    OtaPartitionIdentity running_identity = {};
    OtaPartitionIdentity boot_identity = {};
    OtaPlatformImageState before = OtaPlatformImageState::Unknown;
    const uint32_t floor_before = esp_efuse_read_secure_version();
    if (!partitionIdentity(running, running_identity) ||
        !partitionIdentity(boot, boot_identity) ||
        running_identity.slot != observation.running_partition.slot ||
        running_identity.address != observation.running_partition.address ||
        running_identity.size != observation.running_partition.size ||
        boot_identity.slot != running_identity.slot ||
        boot_identity.address != running_identity.address ||
        boot_identity.size != running_identity.size ||
        running == nullptr || !observeImageState(*running, before) ||
        before != OtaPlatformImageState::Undefined || floor_before == 0 ||
        floor_before != observation.hardware_secure_floor ||
        esp_ota_mark_app_valid_cancel_rollback() != ESP_OK) {
        status_ = PlatformOtaStatus::PersistenceFailure;
        return false;
    }
    OtaPlatformImageState after = OtaPlatformImageState::Unknown;
    const uint32_t floor_after = esp_efuse_read_secure_version();
    const bool exact = observeImageState(*running, after) &&
        after == OtaPlatformImageState::Valid &&
        floor_after == floor_before;
    if (!exact) {
        status_ = PlatformOtaStatus::PersistenceFailure;
        return false;
    }
    unchanged_hardware_floor = floor_after;
    status_ = PlatformOtaStatus::Ok;
    return true;
}

bool EspOtaCoordinatorPlatform::selectBootPartition(
    const OtaPartitionIdentity &target
) {
    if (!ready_ || !isCanonicalOtaPartition(target)) return false;
    const esp_partition_t *partition = canonicalPartition(target.slot);
    if (partition == nullptr) return false;
    const bool ok = esp_ota_set_boot_partition(partition) == ESP_OK;
    status_ = ok ? PlatformOtaStatus::Ok : PlatformOtaStatus::FlashFailure;
    return ok;
}

bool EspOtaCoordinatorPlatform::restart() {
    if (!ready_) return false;
    // A successful reboot does not unwind C++ stack objects.  Release and
    // scrub both caller-owned secret objects before the non-returning platform
    // call; a surprising return remains fail-closed and is cleaned again by
    // the BootGuard failure scope.
    if (state_ != nullptr) clearPersistentState(*state_);
    if (scratch_lease_ != nullptr) scratch_lease_->release();
    scratch_lease_ = nullptr;
    ready_ = false;
    esp_restart();
    status_ = PlatformOtaStatus::FlashFailure;
    return false;
}

bool EspOtaCoordinatorPlatform::rollbackRunningImageAndReboot() {
    if (!ready_) return false;
    // The successful IDF path reboots without C++ stack unwinding, so the
    // decoded credential root must be cleared before crossing that boundary.
    if (state_ != nullptr) clearPersistentState(*state_);
    if (scratch_lease_ != nullptr) scratch_lease_->release();
    scratch_lease_ = nullptr;
    ready_ = false;
    const bool ok = esp_ota_mark_app_invalid_rollback_and_reboot() == ESP_OK;
    status_ = ok ? PlatformOtaStatus::Ok
                 : PlatformOtaStatus::RollbackFailure;
    return ok;
}

bool EspOtaCoordinatorPlatform::markRunningImageValid() {
    if (!ready_) return false;
    const bool ok = esp_ota_mark_app_valid_cancel_rollback() == ESP_OK;
    status_ = ok ? PlatformOtaStatus::Ok
                 : PlatformOtaStatus::RollbackFailure;
    return ok;
}

bool EspOtaCoordinatorPlatform::applyTargetPersistentState(
    const OtaJournalTransaction &transaction
) {
    if (v5_protected_root_mode_ &&
        !v5MaintenanceProtectedRootAccessAllowed(
            V5MaintenanceProtectedRootAccess::
                ApplyTargetPersistentState)) {
        // The role-2 v5 reader has no authority to rewrite the capsule or
        // recreate a retired v4 root.  Any reconciliation state that asks for
        // a protected-root mutation is unsupported and fails closed.
        status_ = PlatformOtaStatus::MaintenanceRequired;
        return false;
    }
    if (!ready_ || state_ == nullptr || atomic_store_ == nullptr ||
        state_blobs_ == nullptr || scratch_lease_ == nullptr ||
        !scratch_lease_->valid() ||
        state_->storage_generation != transaction.persistent_state_generation ||
        state_->provisioning.installed_software_version !=
            transaction.source_software_version ||
        state_->provisioning.minimum_secure_version !=
            transaction.source_minimum_secure_version ||
        state_->provisioning.ota_pending_confirmation ||
        memcmp(state_->provisioning.board_id.bytes, transaction.board_id,
               sizeof(transaction.board_id)) != 0) {
        status_ = PlatformOtaStatus::InvalidState;
        return false;
    }
    state_->provisioning.installed_software_version =
        transaction.target_software_version;
    state_->provisioning.minimum_secure_version =
        transaction.target_secure_version;
    state_->provisioning.ota_pending_partition = 0;
    state_->provisioning.ota_pending_secure_version = 0;
    state_->provisioning.ota_pending_software_version = 0;
    CryptoProvider::secureZero(
        state_->provisioning.ota_pending_image_digest,
        sizeof(state_->provisioning.ota_pending_image_digest));
    const StateCodecStatus committed = atomic_store_->commit(
        *state_blobs_, *state_, *scratch_lease_);
    if (committed != StateCodecStatus::Ok) {
        (void)atomic_store_->load(
            *state_blobs_, *state_, *scratch_lease_);
        status_ = PlatformOtaStatus::PersistenceFailure;
        return false;
    }
    uint8_t root_digest[32] = {};
    size_t root_length = 0;
    const bool matches = state_->storage_generation ==
            transaction.persistent_state_generation + 1U &&
        hashActivePersistentRoot(
            *atomic_store_, *state_blobs_, scratch_lease_->data(),
            scratch_lease_->capacity(),
            root_digest, root_length) &&
        CryptoProvider::constantTimeEqual(
            root_digest, transaction.target_persistent_state_digest,
            sizeof(root_digest));
    CryptoProvider::secureZero(root_digest, sizeof(root_digest));
    status_ = matches ? PlatformOtaStatus::Ok
                      : PlatformOtaStatus::PersistenceFailure;
    return matches;
}

PlatformOtaStatus EspOtaCoordinatorPlatform::status() const { return status_; }

struct ProductionOtaInstaller::Impl {
    StaticSemaphore_t mutex_storage;
    SemaphoreHandle_t mutex;
    PlatformOtaStatus platform_status;
    OtaStatus manifest_status;
    uint16_t manifest_schema;
    OtaManifest manifest_v1;
    OtaManifestV2 manifest_v2;
    VerifiedOtaManifestEvidence manifest_evidence;
    OtaImageContract source_contract;
    OtaMaintenanceLease lease;
    PersistentState *state;
    AtomicPersistentStore *atomic_store;
    StateBlobStore *state_blobs;
    AtomicOtaJournalStore *journal_store;
    OtaJournalBlobStore *journal_blobs;
    OtaJournalRecord *journal;
    MigrationAuthorityBlobStore *authority_blobs;
    MigrationAuthorityCommitJournal *authority_journal;
    MigrationLifecycleBlobStore *lifecycle_blobs;
    AtomicMigrationAuthorityStore migration_authority;
    AtomicMigrationLifecycleLatch migration_lifecycle;
    MigrationAuthorityRecord migration_record;
    MigrationAuthorityMetadata migration_metadata;
    uint64_t boot_session_nonce;
    uint64_t journal_observation_sequence;
    uint64_t next_journal_observation_sequence;
    AtomicPersistentStore::ScratchLease scratch_lease;
    OtaInstallerContractGate contract_gate;
    uint8_t *workspace;
    size_t workspace_capacity;
    const esp_partition_t *partition;
    esp_ota_handle_t handle;
    mbedtls_sha256_context hash;
    bool hash_initialized;
    bool streaming;
    bool journal_ready;
    TaskHandle_t owner_task;
    alignas(max_align_t) uint8_t
        private_working_storage[kOtaInstallerPrivateWorkingBytes];
    bool private_working_in_use;

    class Guard {
    public:
        explicit Guard(Impl &owner)
            : owner_(owner), locked_(owner_.mutex != nullptr &&
                  xSemaphoreTake(owner_.mutex, portMAX_DELAY) == pdTRUE) {}
        ~Guard() {
            if (locked_) (void)xSemaphoreGive(owner_.mutex);
        }
        bool locked() const { return locked_; }
        Guard(const Guard &) = delete;
        Guard &operator=(const Guard &) = delete;
    private:
        Impl &owner_;
        bool locked_;
    };

    Impl()
        : mutex_storage{}, mutex(nullptr),
          platform_status(PlatformOtaStatus::Idle),
          manifest_status(OtaStatus::Ok), manifest_schema(0), manifest_v1{},
          manifest_v2{}, manifest_evidence{}, source_contract{}, lease{},
          state(nullptr),
          atomic_store(nullptr), state_blobs(nullptr), journal_store(nullptr),
          journal_blobs(nullptr), journal(nullptr), authority_blobs(nullptr),
          authority_journal(nullptr), lifecycle_blobs(nullptr),
          migration_authority{}, migration_lifecycle{}, migration_record{},
          migration_metadata{}, boot_session_nonce(0),
          journal_observation_sequence(0),
          next_journal_observation_sequence(0), scratch_lease(),
          contract_gate(),
          workspace(nullptr), workspace_capacity(0), partition(nullptr),
          handle(0), hash{},
          hash_initialized(false), streaming(false),
          journal_ready(false), owner_task(nullptr),
          private_working_storage{}, private_working_in_use(false) {
        mutex = xSemaphoreCreateMutexStatic(&mutex_storage);
    }

    ~Impl() {
        scrubPrivateWorkingStorage(
            private_working_storage, private_working_in_use);
    }

    void reset(bool abort_flash) {
        // esp_ota_begin transfers handle ownership before the streaming/hash
        // state is fully initialized. Handle ownership, not the later
        // `streaming` flag, decides whether an error exit must abort it.
        if (abort_flash && handle != 0) (void)esp_ota_abort(handle);
        if (hash_initialized) mbedtls_sha256_free(&hash);
        CryptoProvider::secureZero(&hash, sizeof(hash));
        CryptoProvider::secureZero(&manifest_v1, sizeof(manifest_v1));
        CryptoProvider::secureZero(&manifest_v2, sizeof(manifest_v2));
        manifest_evidence = VerifiedOtaManifestEvidence();
        CryptoProvider::secureZero(&source_contract,
                                   sizeof(source_contract));
        CryptoProvider::secureZero(&lease, sizeof(lease));
        state = nullptr;
        atomic_store = nullptr;
        state_blobs = nullptr;
        journal_store = nullptr;
        journal_blobs = nullptr;
        journal = nullptr;
        authority_blobs = nullptr;
        authority_journal = nullptr;
        lifecycle_blobs = nullptr;
        migration_lifecycle.clearTransientBindings();
        CryptoProvider::secureZero(
            &migration_record, sizeof(migration_record));
        CryptoProvider::secureZero(
            &migration_metadata, sizeof(migration_metadata));
        boot_session_nonce = 0;
        journal_observation_sequence = 0;
        if (contract_gate.phase() == OtaInstallerContractPhase::Streaming ||
            contract_gate.phase() ==
                OtaInstallerContractPhase::StreamVerified ||
            contract_gate.phase() ==
                OtaInstallerContractPhase::AwaitingReadback ||
            contract_gate.phase() ==
                OtaInstallerContractPhase::ReadyToJournal) {
            contract_gate.abort();
        } else {
            contract_gate.reset();
        }
        scratch_lease.release();
        workspace = nullptr;
        workspace_capacity = 0;
        partition = nullptr;
        handle = 0;
        hash_initialized = false;
        streaming = false;
        journal_ready = false;
        manifest_schema = 0;
        owner_task = nullptr;
    }

    bool calledByOwnerTask() const {
        return owner_task != nullptr &&
            owner_task == xTaskGetCurrentTaskHandle();
    }

    PlatformOtaStatus fail(
        PlatformOtaStatus failure,
        bool abort_flash = true
    ) {
        reset(abort_flash);
        platform_status = failure;
        return failure;
    }
};

ProductionOtaInstaller::ProductionOtaInstaller()
    : impl_(new (std::nothrow) Impl()) {}

ProductionOtaInstaller::~ProductionOtaInstaller() {
    if (impl_ != nullptr) {
        Impl::Guard guard(*impl_);
        if (guard.locked()) impl_->reset(true);
    }
    delete impl_;
    impl_ = nullptr;
}

PlatformOtaStatus ProductionOtaInstaller::begin(
    const uint8_t *encoded_manifest,
    size_t manifest_length,
    const OtaMaintenanceLeaseManager &maintenance_lease,
    const OtaBootObservation &fresh_observation,
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &state_blobs,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &journal,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    AtomicPersistentStore::ScratchLease &&scratch_lease
) {
    if (impl_ == nullptr) return PlatformOtaStatus::ResourceLimit;
    Impl::Guard guard(*impl_);
    if (!guard.locked()) return PlatformOtaStatus::ResourceLimit;
    ScopedPrivateWorkingFrame<
        OtaInstallerBeginWorkingFrame, kOtaInstallerPrivateWorkingBytes>
        private_frame(
            impl_->private_working_storage, impl_->private_working_in_use);
    if (!private_frame.valid()) return PlatformOtaStatus::ResourceLimit;
    OtaInstallerBeginWorkingFrame &working = private_frame.get();
    // A second task cannot abort/replace an owned streaming session. Calls are
    // serialized by the static mutex; task affinity then rejects ownership
    // transfer while the original maintenance task remains active.
    if (impl_->owner_task != nullptr && !impl_->calledByOwnerTask()) {
        return PlatformOtaStatus::InvalidState;
    }
    impl_->reset(true);
    impl_->platform_status = PlatformOtaStatus::Idle;
    // Ownership is consumed before any validation. Every exit below therefore
    // releases and zeroizes the only internal-DRAM workspace; the caller can no
    // longer retain or invalidate the asynchronous installer's storage.
    impl_->scratch_lease = std::move(scratch_lease);
    impl_->owner_task = xTaskGetCurrentTaskHandle();
    if (!impl_->scratch_lease.valid() ||
        impl_->scratch_lease.data() == nullptr ||
        impl_->scratch_lease.capacity() <
            kPersistentImageMaximumBytes ||
        // A same-sized lease from another store is not this protected root's
        // exclusion capability and must never authorize raw workspace use.
        !atomic_store.ownsScratchLease(impl_->scratch_lease) ||
        !atomic_store.loaded() || atomic_store.quarantined() ||
        !journal_store.loaded() || journal_store.quarantined() ||
        journal.phase != OtaJournalPhase::None ||
        !maintenance_lease.validate(journal, fresh_observation) ||
        !maintenance_lease.lease().active ||
        fresh_observation.current_boot_session_nonce == 0 ||
        impl_->next_journal_observation_sequence == UINT64_MAX ||
        maintenance_lease.lease().mode !=
            OtaMaintenanceLeaseMode::NormalRuntime ||
        // This installer is the compatibility-only path.  In particular a
        // V5 operational source may never use it to install a v4 image; the
        // migration authority/lifecycle admission added below is an
        // additional capability boundary, not a substitute for this role
        // separation.
        !otaCompatibilityInstallerSourceRoleAllowed(
            maintenance_lease.sourceContract().role)) {
        return impl_->fail(PlatformOtaStatus::MaintenanceRequired);
    }
    impl_->manifest_status = inspectOtaManifestSchema(
        encoded_manifest, manifest_length, impl_->manifest_schema);
    if (impl_->manifest_status != OtaStatus::Ok) {
        return impl_->fail(PlatformOtaStatus::UnsupportedManifest);
    }

    impl_->partition = esp_ota_get_next_update_partition(nullptr);
    if (!partitionIdentity(impl_->partition, working.target_identity) ||
        working.target_identity.slot ==
            maintenance_lease.lease().source_partition.slot) {
        return impl_->fail(PlatformOtaStatus::PartitionMismatch);
    }
    const OtaPartition target_partition = working.target_identity.slot ==
            OtaImageSlot::Ota0 ? OtaPartition::Ota0 : OtaPartition::Ota1;
    verificationContext(state, target_partition, working.base_context);
    uint32_t image_size = 0;
    if (impl_->manifest_schema == kOtaManifestSchemaVersionV1) {
        impl_->manifest_status = decodeOtaManifest(
            encoded_manifest, manifest_length, impl_->manifest_v1);
        if (impl_->manifest_status == OtaStatus::Ok) {
            impl_->manifest_status = makeVerifiedOtaManifestEvidence(
                impl_->manifest_v1, working.base_context,
                impl_->manifest_evidence);
        }
        image_size = impl_->manifest_v1.image_size;
    } else if (impl_->manifest_schema == kOtaManifestSchemaVersionV2) {
        impl_->manifest_status = decodeOtaManifestV2(
            encoded_manifest, manifest_length, impl_->manifest_v2);
        if (impl_->manifest_status == OtaStatus::Ok) {
            working.v2_context.base = working.base_context;
            working.v2_context.inactive_partition_address =
                working.target_identity.address;
            working.v2_context.inactive_partition_size =
                working.target_identity.size;
            working.v2_context.allowed_image_role_mask =
                otaImageRoleMask(OtaImageRole::CompatibilityOperational);
            working.v2_context.minimum_reader_abi = kRangeLinkOtaReaderAbi;
            working.v2_context.required_journal_abi = kRangeLinkOtaJournalAbi;
            working.v2_context.required_authority_abi =
                kRangeLinkMigrationAuthorityAbi;
            working.v2_context.allowed_feature_mask = kV5Phase2FeatureMask;
            impl_->manifest_status = makeVerifiedOtaManifestV2Evidence(
                impl_->manifest_v2, working.v2_context,
                impl_->manifest_evidence);
            CryptoProvider::secureZero(
                &working.v2_context, sizeof(working.v2_context));
        }
        image_size = impl_->manifest_v2.image_size;
    } else {
        CryptoProvider::secureZero(
            &working.base_context, sizeof(working.base_context));
        return impl_->fail(PlatformOtaStatus::UnsupportedManifest);
    }
    CryptoProvider::secureZero(
        &working.base_context, sizeof(working.base_context));
    if (impl_->manifest_status != OtaStatus::Ok) {
        return impl_->fail(impl_->manifest_status == OtaStatus::ResourceLimit
            ? PlatformOtaStatus::ResourceLimit
            : PlatformOtaStatus::ManifestRejected);
    }
    if (image_size == 0 || image_size > working.target_identity.size) {
        return impl_->fail(PlatformOtaStatus::ImageTooLarge);
    }
    const uint8_t *expected_digest = impl_->manifest_schema ==
            kOtaManifestSchemaVersionV1
        ? impl_->manifest_v1.image_digest : impl_->manifest_v2.image_digest;
    const uint32_t target_secure_version = impl_->manifest_schema ==
            kOtaManifestSchemaVersionV1
        ? impl_->manifest_v1.secure_version
        : impl_->manifest_v2.secure_version;
    if (target_secure_version !=
            maintenance_lease.sourceContract().secure_version ||
        target_secure_version !=
            maintenance_lease.lease().hardware_secure_floor) {
        // Phase 2 has no typed, approved forward-only eFuse-floor transaction.
        // Compatibility and rescue installation therefore preserve the exact
        // running secure version. The maintenance lease separately binds the
        // freshly observed hardware floor before this path is authorized.
        return impl_->fail(PlatformOtaStatus::ManifestRejected);
    }
    if (impl_->contract_gate.begin(image_size, expected_digest) !=
            OtaInstallerContractStatus::Ok) {
        return impl_->fail(PlatformOtaStatus::ManifestRejected);
    }
    const uint64_t begin_observation_sequence =
        ++impl_->next_journal_observation_sequence;

    // First authority boundary: a compatibility-role image may touch flash
    // only while a fresh exact Legacy root and LegacyPermitted lifecycle
    // attest the same physical logical-NONE journal. The permit is consumed
    // in this frame immediately before esp_ota_begin.
    const MigrationLifecycleStatus lifecycle_status =
        impl_->migration_lifecycle.load(
            lifecycle_blobs, state.provisioning.board_id.bytes);
    MigrationAuthorityStatus authority_status =
        lifecycle_status == MigrationLifecycleStatus::Ok
        ? impl_->migration_authority.load(
            authority_blobs, authority_journal,
            impl_->scratch_lease.data(), impl_->scratch_lease.capacity(),
            impl_->migration_record, impl_->migration_metadata)
        : MigrationAuthorityStatus::LifecycleFailure;
    if (authority_status != MigrationAuthorityStatus::Ok ||
        !impl_->migration_lifecycle.bindAuthorityStorage(
            authority_blobs, authority_journal,
            impl_->scratch_lease.data(), impl_->scratch_lease.capacity())) {
        return impl_->fail(PlatformOtaStatus::MaintenanceRequired);
    }
    authority_status = impl_->migration_authority.
        observeLegacyLogicalNoneJournal(
            journal_store, journal_blobs, journal,
            impl_->scratch_lease.data(), impl_->scratch_lease.capacity(),
            working.journal_identity);
    impl_->migration_lifecycle.bindLegacyMutationObservation(
        MigrationLegacyMutationAction::BeginFlash,
        fresh_observation.current_boot_session_nonce,
        begin_observation_sequence, working.journal_identity);
    if (authority_status != MigrationAuthorityStatus::Ok ||
        impl_->migration_authority.issueLifecycleAttestation(
            impl_->migration_lifecycle, working.attestation) !=
            MigrationAuthorityStatus::Ok ||
        impl_->migration_authority.issueLegacyMutationPermit(
            working.attestation, journal_store, journal_blobs, journal,
            MigrationLegacyMutationAction::BeginFlash,
            fresh_observation.current_boot_session_nonce,
            begin_observation_sequence, impl_->scratch_lease.data(),
            impl_->scratch_lease.capacity(), working.permit) !=
            MigrationAuthorityStatus::Ok ||
        !impl_->migration_authority.consumeLegacyMutationPermitBinding(
            working.permit, journal_store, journal_blobs, journal,
            MigrationLegacyMutationAction::BeginFlash,
            fresh_observation.current_boot_session_nonce,
            begin_observation_sequence, impl_->scratch_lease.data(),
            impl_->scratch_lease.capacity())) {
        CryptoProvider::secureZero(
            &working.journal_identity, sizeof(working.journal_identity));
        return impl_->fail(PlatformOtaStatus::MaintenanceRequired);
    }
    CryptoProvider::secureZero(
        &working.journal_identity, sizeof(working.journal_identity));
    if (esp_ota_begin(impl_->partition, image_size, &impl_->handle) != ESP_OK) {
        impl_->contract_gate.recordFlashFailure();
        return impl_->fail(PlatformOtaStatus::FlashFailure, false);
    }
    if (!shaStarts(impl_->hash)) {
        // shaStarts() always initializes the context. A failed starts call is
        // still an initialized object and must be freed before common reset;
        // hash_initialized intentionally means a live streaming hash only.
        mbedtls_sha256_free(&impl_->hash);
        CryptoProvider::secureZero(&impl_->hash, sizeof(impl_->hash));
        return impl_->fail(PlatformOtaStatus::ResourceLimit);
    }
    impl_->hash_initialized = true;
    impl_->source_contract = maintenance_lease.sourceContract();
    impl_->lease = maintenance_lease.lease();
    impl_->state = &state;
    impl_->atomic_store = &atomic_store;
    impl_->state_blobs = &state_blobs;
    impl_->journal_store = &journal_store;
    impl_->journal_blobs = &journal_blobs;
    impl_->journal = &journal;
    impl_->authority_blobs = &authority_blobs;
    impl_->authority_journal = &authority_journal;
    impl_->lifecycle_blobs = &lifecycle_blobs;
    impl_->boot_session_nonce =
        fresh_observation.current_boot_session_nonce;
    impl_->journal_observation_sequence = begin_observation_sequence;
    impl_->workspace = impl_->scratch_lease.data();
    impl_->workspace_capacity = impl_->scratch_lease.capacity();
    impl_->streaming = true;
    impl_->platform_status = PlatformOtaStatus::Ok;
    return PlatformOtaStatus::Ok;
}

PlatformOtaStatus ProductionOtaInstaller::write(
    const uint8_t *bytes,
    size_t length
) {
    if (impl_ == nullptr) return PlatformOtaStatus::InvalidState;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || !impl_->streaming || impl_->handle == 0 ||
        !impl_->calledByOwnerTask()) {
        return PlatformOtaStatus::InvalidState;
    }
    if ((bytes == nullptr && length != 0) ||
        impl_->contract_gate.acceptChunk(length) !=
            OtaInstallerContractStatus::Ok) {
        return impl_->fail(PlatformOtaStatus::ImageInvalid);
    }
    if (length == 0) return PlatformOtaStatus::Ok;
    if (esp_ota_write(impl_->handle, bytes, length) != ESP_OK ||
        mbedtls_sha256_update(&impl_->hash, bytes, length) != 0) {
        impl_->contract_gate.recordFlashFailure();
        return impl_->fail(PlatformOtaStatus::FlashFailure);
    }
    return PlatformOtaStatus::Ok;
}

PlatformOtaStatus ProductionOtaInstaller::finish() {
    if (impl_ == nullptr) return PlatformOtaStatus::InvalidState;
    Impl::Guard guard(*impl_);
    if (!guard.locked()) return PlatformOtaStatus::InvalidState;
    if (!impl_->calledByOwnerTask()) return PlatformOtaStatus::InvalidState;
    ScopedPrivateWorkingFrame<
        OtaInstallerFinishWorkingFrame, kOtaInstallerPrivateWorkingBytes>
        private_frame(
            impl_->private_working_storage, impl_->private_working_in_use);
    if (!private_frame.valid()) return PlatformOtaStatus::ResourceLimit;
    OtaInstallerFinishWorkingFrame &working = private_frame.get();
    if (!impl_->streaming || impl_->handle == 0 ||
        impl_->state == nullptr || impl_->atomic_store == nullptr ||
        impl_->state_blobs == nullptr || impl_->journal_store == nullptr ||
        impl_->journal_blobs == nullptr || impl_->journal == nullptr ||
        impl_->authority_blobs == nullptr ||
        impl_->authority_journal == nullptr ||
        impl_->lifecycle_blobs == nullptr ||
        impl_->boot_session_nonce == 0 ||
        impl_->journal_observation_sequence == 0 ||
        !impl_->scratch_lease.valid() ||
        impl_->workspace != impl_->scratch_lease.data() ||
        impl_->workspace_capacity != impl_->scratch_lease.capacity()) {
        return impl_->fail(PlatformOtaStatus::InvalidState);
    }
    const bool streamed = mbedtls_sha256_finish(
        &impl_->hash, working.streamed_digest) == 0;
    mbedtls_sha256_free(&impl_->hash);
    impl_->hash_initialized = false;
    const OtaInstallerContractStatus stream_status = streamed
        ? impl_->contract_gate.finishStream(working.streamed_digest)
        : OtaInstallerContractStatus::DigestMismatch;
    if (!streamed || stream_status != OtaInstallerContractStatus::Ok) {
        CryptoProvider::secureZero(
            working.streamed_digest, sizeof(working.streamed_digest));
        return impl_->fail(stream_status == OtaInstallerContractStatus::ShortImage
            ? PlatformOtaStatus::ImageInvalid
            : PlatformOtaStatus::DigestMismatch);
    }
    CryptoProvider::secureZero(
        working.streamed_digest, sizeof(working.streamed_digest));
    const esp_ota_handle_t completed = impl_->handle;
    impl_->handle = 0;
    impl_->streaming = false;
    const bool flash_completed = esp_ota_end(completed) == ESP_OK;
    if (impl_->contract_gate.completeFlash(flash_completed) !=
            OtaInstallerContractStatus::Ok) {
        return impl_->fail(PlatformOtaStatus::ImageInvalid, false);
    }

    const bool readback_ok = readFullImageEvidence(
        *impl_->partition, 0, working.target_evidence);
    const bool descriptor_matches = readback_ok &&
        working.target_evidence.descriptor_present && (impl_->manifest_schema ==
            kOtaManifestSchemaVersionV1
        ? descriptorMeetsV1Compatibility(
            working.target_evidence.descriptor, impl_->manifest_v1)
        : otaImageDescriptorMatchesManifest(
            working.target_evidence.descriptor, impl_->manifest_v2));
    const OtaInstallerContractStatus readback_status =
        impl_->contract_gate.verifyReadback(
            working.target_evidence.image.image_size,
            working.target_evidence.image.image_digest,
            working.target_evidence.valid_descriptor_count,
            descriptor_matches);
    if (readback_status != OtaInstallerContractStatus::Ok) {
        return impl_->fail(
            readback_status == OtaInstallerContractStatus::DescriptorMismatch
                ? PlatformOtaStatus::DescriptorMismatch
                : PlatformOtaStatus::DigestMismatch,
            false);
    }

    const bool frozen_root =
        impl_->state->storage_generation ==
            impl_->lease.persistent_state_generation &&
        !impl_->state->provisioning.ota_pending_confirmation &&
        hashActivePersistentRoot(
            *impl_->atomic_store, *impl_->state_blobs, impl_->workspace,
            impl_->workspace_capacity, working.source_root_digest,
            working.source_root_length) &&
        CryptoProvider::constantTimeEqual(
            working.source_root_digest,
            impl_->lease.persistent_state_digest,
            sizeof(working.source_root_digest));
    CryptoProvider::secureZero(
        working.source_root_digest, sizeof(working.source_root_digest));
    if (!frozen_root) {
        return impl_->fail(PlatformOtaStatus::MaintenanceRequired, false);
    }

    const OtaTransactionContractStatus target_root_status =
        calculateTargetPersistentStateDigest(
            *impl_->state,
            working.target_evidence.image.software_version,
            working.target_evidence.image.secure_version,
            impl_->workspace, impl_->workspace_capacity,
            working.target_root_digest);
    if (target_root_status != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(
            working.target_root_digest,
            sizeof(working.target_root_digest));
        return impl_->fail(PlatformOtaStatus::PersistenceFailure, false);
    }

    // The generic production installer is deliberately limited to the
    // compatibility operational role above. Rescue parking and rescue-to-v5
    // use distinct receipt-bound sessions and must never be inferred from a
    // raw manifest/role pair here.
    working.contract.kind = OtaTransactionKind::CompatibilityUpdate;
    memcpy(working.contract.board_id, impl_->lease.board_id,
           sizeof(working.contract.board_id));
    working.contract.verified_manifest = impl_->manifest_evidence;
    working.contract.source = impl_->source_contract;
    working.contract.target = imageContractFromEvidence(
        working.target_evidence);
    working.contract.source_minimum_secure_version =
        impl_->state->provisioning.minimum_secure_version;
    working.contract.persistent_state_generation =
        impl_->lease.persistent_state_generation;
    working.contract.persistent_state_installed_software_version =
        impl_->state->provisioning.installed_software_version;
    memcpy(working.contract.persistent_state_digest,
           impl_->lease.persistent_state_digest,
           sizeof(working.contract.persistent_state_digest));
    memcpy(working.contract.target_persistent_state_digest,
           working.target_root_digest,
           sizeof(working.contract.target_persistent_state_digest));
    CryptoProvider::secureZero(
        working.target_root_digest, sizeof(working.target_root_digest));

    const OtaTransactionContractStatus transaction_status =
        impl_->manifest_schema == kOtaManifestSchemaVersionV2
        ? makeVerifiedSignedV2OtaTransaction(
            impl_->manifest_v2, working.contract, working.transaction)
        : makeVerifiedSignedV1OtaTransaction(
            impl_->manifest_v1, working.contract, working.transaction);
    CryptoProvider::secureZero(
        &working.contract, sizeof(working.contract));
    if (transaction_status != OtaTransactionContractStatus::Ok) {
        return impl_->fail(PlatformOtaStatus::ManifestRejected, false);
    }

    // Second, distinct authority boundary. Flash completion does not grant
    // journal publication. Reload all durable roots, advance the local
    // observation serial, and consume a PublishJournal-only permit directly
    // before beginVerifiedTransaction.
    if (impl_->journal_observation_sequence == 0 ||
        impl_->next_journal_observation_sequence == UINT64_MAX) {
        return impl_->fail(PlatformOtaStatus::MaintenanceRequired, false);
    }
    const uint64_t publish_sequence =
        ++impl_->next_journal_observation_sequence;
    const MigrationLifecycleStatus publish_lifecycle_status =
        impl_->migration_lifecycle.load(
            *impl_->lifecycle_blobs,
            impl_->state->provisioning.board_id.bytes);
    MigrationAuthorityStatus publish_authority_status =
        publish_lifecycle_status == MigrationLifecycleStatus::Ok
        ? impl_->migration_authority.load(
            *impl_->authority_blobs, *impl_->authority_journal,
            impl_->workspace, impl_->workspace_capacity,
            impl_->migration_record, impl_->migration_metadata)
        : MigrationAuthorityStatus::LifecycleFailure;
    if (publish_authority_status != MigrationAuthorityStatus::Ok ||
        !impl_->migration_lifecycle.bindAuthorityStorage(
            *impl_->authority_blobs, *impl_->authority_journal,
            impl_->workspace, impl_->workspace_capacity)) {
        return impl_->fail(PlatformOtaStatus::MaintenanceRequired, false);
    }
    publish_authority_status = impl_->migration_authority.
        observeLegacyLogicalNoneJournal(
            *impl_->journal_store, *impl_->journal_blobs, *impl_->journal,
            impl_->workspace, impl_->workspace_capacity,
            working.journal_identity);
    impl_->migration_lifecycle.bindLegacyMutationObservation(
        MigrationLegacyMutationAction::PublishJournal,
        impl_->boot_session_nonce, publish_sequence,
        working.journal_identity);
    if (publish_authority_status != MigrationAuthorityStatus::Ok ||
        impl_->migration_authority.issueLifecycleAttestation(
            impl_->migration_lifecycle, working.attestation) !=
            MigrationAuthorityStatus::Ok ||
        impl_->migration_authority.issueLegacyMutationPermit(
            working.attestation, *impl_->journal_store,
            *impl_->journal_blobs, *impl_->journal,
            MigrationLegacyMutationAction::PublishJournal,
            impl_->boot_session_nonce, publish_sequence,
            impl_->workspace, impl_->workspace_capacity,
            working.permit) != MigrationAuthorityStatus::Ok ||
        !impl_->migration_authority.consumeLegacyMutationPermitBinding(
            working.permit, *impl_->journal_store,
            *impl_->journal_blobs, *impl_->journal,
            MigrationLegacyMutationAction::PublishJournal,
            impl_->boot_session_nonce, publish_sequence,
            impl_->workspace, impl_->workspace_capacity)) {
        CryptoProvider::secureZero(
            &working.journal_identity, sizeof(working.journal_identity));
        return impl_->fail(PlatformOtaStatus::MaintenanceRequired, false);
    }
    CryptoProvider::secureZero(
        &working.journal_identity, sizeof(working.journal_identity));
    const OtaJournalStatus journaled =
        impl_->journal_store->beginVerifiedTransaction(
        *impl_->journal_blobs, *impl_->journal, working.transaction);
    if (impl_->contract_gate.completeJournal(
            journaled == OtaJournalStatus::Ok) !=
            OtaInstallerContractStatus::Ok) {
        return impl_->fail(PlatformOtaStatus::JournalFailure, false);
    }
    impl_->journal_ready = true;
    impl_->platform_status = PlatformOtaStatus::Ok;
    // Success is also a terminal exit for the maintenance workspace. Preserve
    // only the durable outcome flag after scrubbing all transient material.
    impl_->reset(false);
    impl_->journal_ready = true;
    impl_->platform_status = PlatformOtaStatus::Ok;
    return PlatformOtaStatus::Ok;
}

void ProductionOtaInstaller::abort() {
    if (impl_ == nullptr) return;
    Impl::Guard guard(*impl_);
    if (!guard.locked() ||
        (impl_->owner_task != nullptr && !impl_->calledByOwnerTask())) return;
    impl_->reset(true);
    impl_->platform_status = PlatformOtaStatus::Idle;
}

bool ProductionOtaInstaller::active() const {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    return guard.locked() && impl_->streaming;
}

bool ProductionOtaInstaller::journalReady() const {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    return guard.locked() && impl_->journal_ready;
}

PlatformOtaStatus ProductionOtaInstaller::status() const {
    if (impl_ == nullptr) return PlatformOtaStatus::ResourceLimit;
    Impl::Guard guard(*impl_);
    return guard.locked() ? impl_->platform_status
                          : PlatformOtaStatus::ResourceLimit;
}

OtaStatus ProductionOtaInstaller::manifestStatus() const {
    if (impl_ == nullptr) return OtaStatus::InvalidArgument;
    Impl::Guard guard(*impl_);
    return guard.locked() ? impl_->manifest_status
                          : OtaStatus::ResourceLimit;
}

struct ProductionOtaBootGuard::Impl {
    struct BeginWorkingSet final {
        LegacyOtaBridgeDurableStageObservation bridge_stage;
        OtaBootObservation observation;
        VerifiedLegacyOtaBridgeEvidence bridge_evidence;
        OtaObservedImage factory_normalization_image;
        uint32_t factory_normalization_floor;
        bool factory_normalization_pending;
        bool pristine_bootstrap_mutation_seen;

        BeginWorkingSet()
            : bridge_stage{}, observation{}, bridge_evidence{},
              factory_normalization_image{}, factory_normalization_floor(0),
              factory_normalization_pending(false),
              pristine_bootstrap_mutation_seen(false) {}

        ~BeginWorkingSet() { clearAll(); }

        void clearIteration() {
            CryptoProvider::secureZero(&bridge_stage, sizeof(bridge_stage));
            CryptoProvider::secureZero(&observation, sizeof(observation));
            bridge_evidence.~VerifiedLegacyOtaBridgeEvidence();
            new (&bridge_evidence) VerifiedLegacyOtaBridgeEvidence();
        }

        void clearAll() {
            clearIteration();
            CryptoProvider::secureZero(
                &factory_normalization_image,
                sizeof(factory_normalization_image));
            factory_normalization_floor = 0;
            factory_normalization_pending = false;
            pristine_bootstrap_mutation_seen = false;
        }
    } begin_working;

    EspOtaCoordinatorPlatform platform;
    OtaBootCoordinator coordinator;
    EspLegacyOtaBridgePlatform legacy_platform;
    LegacyOtaBridgeCoordinator legacy_coordinator;
    AtomicOtaJournalStore *journal_store;
    OtaJournalBlobStore *journal_blobs;
    OtaJournalRecord journal;
    OtaBootObservation terminal_observation;
    alignas(uint32_t) uint8_t image_read_workspace[
        kPartitionReadChunkBytes + kDescriptorOverlapBytes];
    PlatformOtaStatus platform_status;
    bool runtime_healthy;
    bool maintenance_ready;
    bool rescue_validation_write_ready;
    bool terminal_observation_valid;
    bool runtime_faulted;
    bool image_read_workspace_borrowed;
    TaskHandle_t owner_task;
    alignas(uint32_t) uint32_t begin_active;

    Impl()
        : begin_working{}, platform{}, coordinator{}, legacy_platform{},
          legacy_coordinator{},
          journal_store(nullptr), journal_blobs(nullptr), journal{},
          terminal_observation{}, image_read_workspace{},
          platform_status(PlatformOtaStatus::Idle),
          runtime_healthy(false), maintenance_ready(false),
          rescue_validation_write_ready(false),
          terminal_observation_valid(false), runtime_faulted(false),
          image_read_workspace_borrowed(false), owner_task(nullptr),
          begin_active(0) {
        initializeOtaJournalNone(journal);
    }
};

ProductionOtaBootGuard::ProductionOtaBootGuard()
    : impl_(nullptr), lifecycle_state_(kOtaBootGuardLifecycleUnbegun) {
    static_assert(sizeof(Impl) == kProductionOtaBootGuardOwnedBytes,
                  "OTA boot-guard INTERNAL owner size changed");
}

ProductionOtaBootGuard::~ProductionOtaBootGuard() {
    Impl *const prior = impl_;
    impl_ = nullptr;
    __atomic_store_n(
        &lifecycle_state_, kOtaBootGuardLifecycleReleased,
        __ATOMIC_RELEASE);
    if (prior == nullptr) return;
    prior->platform.endScratchSession();
    prior->~Impl();
    releaseOtaBootGuardStorage(prior, sizeof(Impl));
}

ProductionOtaBootGuardReleaseStatus ProductionOtaBootGuard::releaseImpl(
    ProductionOtaBootGuardReleaseMode mode
) {
    // The calling contracts guarantee that no reader survives this explicit
    // ownership handoff; begin_active=2 prevents a new begin operation.
    return releaseOtaBootGuardOwnedStorage(
        impl_, lifecycle_state_, mode, [](Impl *prior) {
            prior->platform.endScratchSession();
            prior->legacy_platform.endScratchSession();
            prior->~Impl();
        });
}

ProductionOtaBootGuardReleaseStatus
ProductionOtaBootGuard::releaseAfterNormalRuntimeHandoff() {
    return releaseImpl(
        ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff);
}

ProductionOtaBootGuardReleaseStatus ProductionOtaBootGuard::
releaseAfterRescueValidationWriteAuthorizationConsumed() {
    return releaseImpl(
        ProductionOtaBootGuardReleaseMode::
            RescueValidationWriteAuthorizationConsumed);
}

bool ProductionOtaBootGuard::begin(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &state_blobs,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    LegacyOtaBridgeStageBlobStore &bridge_blobs,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    AtomicPersistentStore::ScratchLease &scratch_lease,
    const HardwareSecurityStatus &hardware_security,
    bool pristine_bootstrap_only,
    OtaLocalHealth offline_local_health
) {
    void *const storage = claimOtaBootGuardBeginStorage(
        lifecycle_state_, sizeof(Impl), alignof(Impl));
    if (storage == nullptr) return false;
    impl_ = new (storage) Impl();
    const bool result = beginInternal(
        state, &atomic_store, &state_blobs, nullptr,
        journal_store, journal_blobs, &bridge_blobs, &authority_blobs,
        &authority_journal, &lifecycle_blobs, scratch_lease,
        hardware_security, pristine_bootstrap_only, offline_local_health);
    publishOtaBootGuardBeginFinished(lifecycle_state_);
    return result;
}

bool ProductionOtaBootGuard::beginV5Maintenance(
    PersistentState &state,
    V5ProtectedRootObservation &protected_root,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    AtomicPersistentStore::ScratchLease &scratch_lease,
    const HardwareSecurityStatus &hardware_security,
    OtaLocalHealth offline_local_health
) {
    void *const storage = claimOtaBootGuardBeginStorage(
        lifecycle_state_, sizeof(Impl), alignof(Impl));
    if (storage == nullptr) return false;
    impl_ = new (storage) Impl();
    const bool result = beginInternal(
        state, nullptr, nullptr, &protected_root,
        journal_store, journal_blobs, nullptr, nullptr, nullptr, nullptr,
        scratch_lease, hardware_security, false, offline_local_health);
    publishOtaBootGuardBeginFinished(lifecycle_state_);
    return result;
}

bool ProductionOtaBootGuard::beginInternal(
    PersistentState &state,
    AtomicPersistentStore *atomic_store,
    StateBlobStore *state_blobs,
    V5ProtectedRootObservation *v5_protected_root,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    LegacyOtaBridgeStageBlobStore *bridge_blobs,
    MigrationAuthorityBlobStore *authority_blobs,
    MigrationAuthorityCommitJournal *authority_journal,
    MigrationLifecycleBlobStore *lifecycle_blobs,
    AtomicPersistentStore::ScratchLease &scratch_lease,
    const HardwareSecurityStatus &hardware_security,
    bool pristine_bootstrap_only,
    OtaLocalHealth offline_local_health
) {
    const bool v5_maintenance = v5_protected_root != nullptr;
    if ((!v5_maintenance &&
         (atomic_store == nullptr || state_blobs == nullptr ||
          bridge_blobs == nullptr || authority_blobs == nullptr ||
          authority_journal == nullptr || lifecycle_blobs == nullptr)) ||
        (v5_maintenance &&
         (pristine_bootstrap_only ||
          v5MaintenanceProtectedRootAccessAllowed(
              V5MaintenanceProtectedRootAccess::
                  LegacyCompatibilityBridgeMutation)))) {
        return false;
    }
    // A false result is terminal for this boot's pre-network setup.  The
    // caller supplied both the decoded credential-bearing root and the sole
    // internal-DRAM codec workspace, so failure must revoke both before it can
    // return.  Declare this before the platform binding below: reverse-order
    // destruction first detaches all borrowed scratch pointers, then clears
    // state and releases (therefore fully wipes) the move-only lease.
    struct ScopedFailureSecretCleanup {
        PersistentState &state;
        AtomicPersistentStore::ScratchLease &scratch_lease;
        bool armed;

        ~ScopedFailureSecretCleanup() {
            if (!armed) return;
            clearPersistentState(state);
            scratch_lease.release();
        }

        void disarm() { armed = false; }
    } failure_cleanup{state, scratch_lease, true};

    if (impl_ == nullptr) return false;
    const TaskHandle_t current_task = xTaskGetCurrentTaskHandle();
    if (current_task == nullptr ||
        (impl_->owner_task != nullptr && impl_->owner_task != current_task)) {
        return false;
    }
    impl_->owner_task = current_task;
    uint32_t expected_inactive = 0;
    if (!__atomic_compare_exchange_n(
            &impl_->begin_active, &expected_inactive, UINT32_C(1), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return false;
    }
    struct ScopedBeginGuard final {
        uint32_t *active;
        ~ScopedBeginGuard() {
            __atomic_store_n(active, UINT32_C(0), __ATOMIC_RELEASE);
        }
    } begin_guard{&impl_->begin_active};
    impl_->begin_working.clearAll();
    struct ScopedBeginWorkingSetClear final {
        Impl::BeginWorkingSet &working;
        ~ScopedBeginWorkingSetClear() { working.clearAll(); }
    } working_clear{impl_->begin_working};
    impl_->runtime_healthy = false;
    impl_->maintenance_ready = false;
    impl_->rescue_validation_write_ready = false;
    impl_->terminal_observation_valid = false;
    impl_->runtime_faulted = false;
    CryptoProvider::secureZero(
        &impl_->terminal_observation, sizeof(impl_->terminal_observation));
    if (!impl_->platform.bindImageReadWorkspace(
            impl_->image_read_workspace,
            sizeof(impl_->image_read_workspace),
            &impl_->image_read_workspace_borrowed)) {
        impl_->platform_status = PlatformOtaStatus::ResourceLimit;
        impl_->runtime_faulted = true;
        return false;
    }
    const bool platform_started = v5_maintenance
        ? impl_->platform.beginV5Maintenance(
            state, *v5_protected_root, scratch_lease)
        : impl_->platform.begin(
            state, *atomic_store, *state_blobs, scratch_lease);
    const bool legacy_started = v5_maintenance ||
        impl_->legacy_platform.begin(
            state, *atomic_store, *state_blobs, *bridge_blobs,
            *authority_blobs, *authority_journal, *lifecycle_blobs,
            scratch_lease);
    if (!platform_started || !legacy_started) {
        impl_->platform.endScratchSession();
        impl_->legacy_platform.endScratchSession();
        impl_->platform_status = PlatformOtaStatus::InvalidState;
        impl_->runtime_faulted = true;
        return false;
    }
    struct ScopedScratchBinding {
        EspOtaCoordinatorPlatform &platform;
        EspLegacyOtaBridgePlatform &legacy_platform;
        ~ScopedScratchBinding() {
            legacy_platform.endScratchSession();
            platform.endScratchSession();
        }
    } binding{impl_->platform, impl_->legacy_platform};
    impl_->journal_store = &journal_store;
    impl_->journal_blobs = &journal_blobs;
    const OtaJournalStatus loaded = journal_store.load(
        journal_blobs, impl_->journal);
    if (loaded != OtaJournalStatus::Ok) {
        impl_->platform_status = PlatformOtaStatus::JournalFailure;
        impl_->runtime_faulted = true;
        return false;
    }
    uint8_t nonce_bytes[8] = {};
    if (CryptoProvider::randomBytes(nonce_bytes, sizeof(nonce_bytes)) !=
            CryptoStatus::Ok) {
        CryptoProvider::secureZero(nonce_bytes, sizeof(nonce_bytes));
        impl_->platform_status = PlatformOtaStatus::ResourceLimit;
        impl_->runtime_faulted = true;
        return false;
    }
    uint64_t nonce = 0;
    for (size_t index = 0; index < sizeof(nonce_bytes); ++index) {
        nonce = (nonce << 8U) | nonce_bytes[index];
    }
    CryptoProvider::secureZero(nonce_bytes, sizeof(nonce_bytes));
    if (!impl_->coordinator.beginBootSession(nonce) ||
        (!v5_maintenance &&
         (!impl_->legacy_coordinator.beginBootSession(nonce) ||
          !impl_->legacy_platform.beginBootSession(nonce)))) {
        impl_->platform_status = PlatformOtaStatus::ResourceLimit;
        impl_->runtime_faulted = true;
        return false;
    }

    for (uint64_t sequence = 1;
         sequence <= kOtaBootMaximumFreshObservations; ++sequence) {
        impl_->begin_working.clearIteration();
        LegacyOtaBridgeDurableStageObservation &bridge_stage =
            impl_->begin_working.bridge_stage;
        const LegacyOtaBridgeStoreStatus bridge_loaded = v5_maintenance
            ? LegacyOtaBridgeStoreStatus::Empty
            : impl_->legacy_platform.loadDurableStage(bridge_stage);
        if (!v5_maintenance &&
            bridge_loaded == LegacyOtaBridgeStoreStatus::Degraded) {
            if (impl_->legacy_platform.repairDurableStage() !=
                    LegacyOtaBridgeStoreStatus::Ok) {
                impl_->platform_status = PlatformOtaStatus::PersistenceFailure;
                impl_->runtime_faulted = true;
                return false;
            }
            continue;
        }
        if (!v5_maintenance &&
            bridge_loaded != LegacyOtaBridgeStoreStatus::Ok &&
            bridge_loaded != LegacyOtaBridgeStoreStatus::Empty &&
            bridge_loaded != LegacyOtaBridgeStoreStatus::FirstWriteTorn) {
            impl_->platform_status = bridge_loaded ==
                    LegacyOtaBridgeStoreStatus::ResourceLimit
                ? PlatformOtaStatus::ResourceLimit
                : PlatformOtaStatus::PersistenceFailure;
            impl_->runtime_faulted = true;
            return false;
        }
        OtaBootObservation &observation =
            impl_->begin_working.observation;
        const OtaJournalQuality quality =
            journal_store.recoveredFromCorruptPeer()
            ? OtaJournalQuality::RecoveredCorruptPeer
            : OtaJournalQuality::Clean;
        const bool unresolved_bridge = !v5_maintenance && bridge_loaded ==
                LegacyOtaBridgeStoreStatus::Ok &&
            (bridge_stage.status ==
                    LegacyOtaBridgeDurableStageStatus::StagedExact ||
             bridge_stage.status ==
                    LegacyOtaBridgeDurableStageStatus::RollbackStagedExact ||
             bridge_stage.status ==
                    LegacyOtaBridgeDurableStageStatus::
                        BootstrapCompletedExact ||
             bridge_stage.status ==
                    LegacyOtaBridgeDurableStageStatus::
                        RollbackCompletedExact);
        const OtaPartitionIdentity *bridge_source = unresolved_bridge
            ? &bridge_stage.identity.source_image.partition : nullptr;
        const OtaPartitionIdentity *bridge_target = unresolved_bridge
            ? &bridge_stage.identity.target_image.partition : nullptr;
        if (!impl_->platform.buildObservation(
                impl_->journal, quality, offline_local_health, observation,
                bridge_source, bridge_target)) {
            impl_->platform_status = PlatformOtaStatus::ObservationFailure;
            impl_->runtime_faulted = true;
            return false;
        }

        if (impl_->begin_working.factory_normalization_pending) {
            const bool exact = observation.running_state ==
                    OtaPlatformImageState::Valid &&
                observation.running_image.state ==
                    OtaPlatformImageState::Valid &&
                observation.hardware_secure_floor_status ==
                    OtaHardwareSecureFloorStatus::Complete &&
                observation.hardware_secure_floor ==
                    impl_->begin_working.factory_normalization_floor &&
                observedImageIdentityEqual(
                    observation.running_image,
                    impl_->begin_working.factory_normalization_image);
            CryptoProvider::secureZero(
                &impl_->begin_working.factory_normalization_image,
                sizeof(impl_->begin_working.factory_normalization_image));
            impl_->begin_working.factory_normalization_pending = false;
            if (!exact) {
                CryptoProvider::secureZero(
                    &observation, sizeof(observation));
                impl_->platform_status =
                    PlatformOtaStatus::PersistenceFailure;
                impl_->runtime_faulted = true;
                return false;
            }
        } else {
            const FactoryOtaNormalizationDecision normalization =
                decideFactoryOtaNormalization(
                    hardware_security, impl_->journal, observation);
            if (normalization == FactoryOtaNormalizationDecision::Reject) {
                CryptoProvider::secureZero(
                    &observation, sizeof(observation));
                impl_->platform_status = PlatformOtaStatus::Quarantined;
                impl_->runtime_faulted = true;
                return false;
            }
            if (normalization == FactoryOtaNormalizationDecision::
                    AuthorizeMarkValid) {
                impl_->begin_working.factory_normalization_image =
                    observation.running_image;
                if (!impl_->platform.normalizeFactoryUndefinedRunningImage(
                        hardware_security, impl_->journal, observation,
                        impl_->begin_working.factory_normalization_floor)) {
                    CryptoProvider::secureZero(
                        &impl_->begin_working.factory_normalization_image,
                        sizeof(
                            impl_->begin_working.factory_normalization_image));
                    CryptoProvider::secureZero(
                        &observation, sizeof(observation));
                    impl_->platform_status = impl_->platform.status();
                    impl_->runtime_faulted = true;
                    return false;
                }
                impl_->begin_working.factory_normalization_pending = true;
                CryptoProvider::secureZero(
                    &observation, sizeof(observation));
                continue;
            }
        }
        impl_->coordinator.populateVolatileEvidence(observation);

        VerifiedLegacyOtaBridgeEvidence &bridge_evidence =
            impl_->begin_working.bridge_evidence;
        const VerifiedLegacyOtaBridgeEvidence *prepared_bridge = nullptr;
        if (!v5_maintenance &&
            prepareLegacyOtaBridgeEvidence(
                state, impl_->journal, observation, scratch_lease.data(),
                scratch_lease.capacity(), bridge_evidence) ==
                LegacyOtaBridgePrepareStatus::Ok) {
            prepared_bridge = &bridge_evidence;
        }

        if (!v5_maintenance &&
            bridge_loaded == LegacyOtaBridgeStoreStatus::FirstWriteTorn) {
            // Recovery is an authority-owned same-frame mutation: a fresh
            // post-reboot action proof is consumed before the private stage
            // store primitive rewrites and fully reads back both slots.
            const bool recovered = prepared_bridge != nullptr &&
                impl_->legacy_platform.recoverTornFirstWrite(
                    sequence, impl_->journal, observation,
                    *prepared_bridge, bridge_stage);
            CryptoProvider::secureZero(&observation, sizeof(observation));
            if (!recovered) {
                impl_->platform_status =
                    PlatformOtaStatus::PersistenceFailure;
                impl_->runtime_faulted = true;
                return false;
            }
            impl_->begin_working.pristine_bootstrap_mutation_seen = true;
            continue;
        }

        // RollbackCompleted is still an unresolved authority handoff.  Only
        // the exact authority-root-bound Consumed record may bypass the
        // one-time bridge on subsequent OTA/root generations.
        const bool historical_bridge = v5_maintenance ||
            bridge_stage.status ==
                LegacyOtaBridgeDurableStageStatus::BootstrapConsumedExact;
        if (!historical_bridge) {
            impl_->legacy_platform.bindFreshObservation(
                sequence, impl_->journal, observation);
            const LegacyOtaBridgeCoordinatorResult bridge_result =
                impl_->legacy_coordinator.step(
                    sequence, impl_->journal, observation, prepared_bridge,
                    bridge_stage, impl_->legacy_platform);
            if (bridge_result.status != LegacyOtaBridgeCoordinatorStatus::Ok ||
                impl_->legacy_coordinator.quarantined()) {
                CryptoProvider::secureZero(
                    &observation, sizeof(observation));
                impl_->platform_status = bridge_result.status ==
                        LegacyOtaBridgeCoordinatorStatus::EvidenceFailure
                    ? PlatformOtaStatus::ObservationFailure
                    : bridge_result.status ==
                            LegacyOtaBridgeCoordinatorStatus::PlatformFailure
                        ? PlatformOtaStatus::PersistenceFailure
                        : PlatformOtaStatus::Quarantined;
                impl_->runtime_faulted = true;
                return false;
            }
            if (bridge_result.mutation_attempted) {
                CryptoProvider::secureZero(
                    &observation, sizeof(observation));
                if (!bridge_result.mutation_succeeded) {
                    impl_->platform_status =
                        PlatformOtaStatus::PersistenceFailure;
                    impl_->runtime_faulted = true;
                    return false;
                }
                impl_->begin_working.pristine_bootstrap_mutation_seen = true;
                continue;
            }
        }

        // Empty authority+lifecycle preflight grants only the narrow bridge
        // bootstrap path. It cannot fall through to generic reconciliation,
        // even when a stale/malicious bridge record claims to be historical.
        if (pristine_bootstrap_only &&
            (!historical_bridge ||
             !impl_->begin_working.pristine_bootstrap_mutation_seen)) {
            CryptoProvider::secureZero(&observation, sizeof(observation));
            impl_->platform_status = PlatformOtaStatus::Quarantined;
            impl_->runtime_faulted = true;
            return false;
        }

        const OtaCoordinatorResult reconciled = impl_->coordinator.step(
            sequence, observation, journal_store, journal_blobs,
            impl_->journal, impl_->platform);
        if (reconciled.status != OtaCoordinatorStatus::Ok ||
            impl_->coordinator.quarantined()) {
            CryptoProvider::secureZero(&observation, sizeof(observation));
            impl_->platform_status = reconciled.status ==
                    OtaCoordinatorStatus::JournalFailure
                ? PlatformOtaStatus::JournalFailure
                : reconciled.status == OtaCoordinatorStatus::PlatformFailure
                    ? impl_->platform.status()
                    : PlatformOtaStatus::Quarantined;
            impl_->runtime_faulted = true;
            return false;
        }
        const PlatformOtaBootTerminalKind terminal_kind =
            platformOtaBootTerminalKind(
                reconciled.decision.action,
                reconciled.mutation == OtaMutationKind::None,
                v5_maintenance);
        if (terminal_kind == PlatformOtaBootTerminalKind::NormalRuntime) {
            impl_->terminal_observation = observation;
            impl_->terminal_observation_valid = true;
            CryptoProvider::secureZero(&observation, sizeof(observation));
            impl_->platform_status = PlatformOtaStatus::Ok;
            impl_->runtime_healthy = true;
            failure_cleanup.disarm();
            return true;
        }
        if (terminal_kind ==
                PlatformOtaBootTerminalKind::RescueMaintenance) {
            impl_->terminal_observation = observation;
            impl_->terminal_observation_valid = true;
            CryptoProvider::secureZero(&observation, sizeof(observation));
            impl_->platform_status = PlatformOtaStatus::Ok;
            impl_->maintenance_ready = true;
            failure_cleanup.disarm();
            return true;
        }
        if (terminal_kind ==
                PlatformOtaBootTerminalKind::RescueValidationWrite) {
            impl_->terminal_observation = observation;
            impl_->terminal_observation_valid = true;
            CryptoProvider::secureZero(&observation, sizeof(observation));
            impl_->platform_status = PlatformOtaStatus::Ok;
            impl_->rescue_validation_write_ready = true;
            failure_cleanup.disarm();
            return true;
        }
        if (reconciled.decision.action ==
                OtaReconcileAction::AwaitLocalHealth &&
            reconciled.mutation == OtaMutationKind::None) {
            CryptoProvider::secureZero(&observation, sizeof(observation));
            impl_->platform_status = PlatformOtaStatus::InvalidState;
            impl_->runtime_faulted = true;
            return false;
        }
        CryptoProvider::secureZero(&observation, sizeof(observation));
    }
    impl_->platform_status = PlatformOtaStatus::Quarantined;
    impl_->runtime_faulted = true;
    return false;
}

bool ProductionOtaBootGuard::healthy() const {
    return impl_ != nullptr && impl_->runtime_healthy &&
        !impl_->runtime_faulted;
}

bool ProductionOtaBootGuard::maintenanceReady() const {
    return impl_ != nullptr && impl_->maintenance_ready &&
        !impl_->runtime_faulted;
}

bool ProductionOtaBootGuard::rescueValidationWriteReady() const {
    return impl_ != nullptr && impl_->rescue_validation_write_ready &&
        !impl_->runtime_healthy && !impl_->maintenance_ready &&
        !impl_->runtime_faulted;
}

bool ProductionOtaBootGuard::faulted() const {
    return impl_ == nullptr || impl_->runtime_faulted;
}

PlatformOtaStatus ProductionOtaBootGuard::status() const {
    return impl_ == nullptr ? PlatformOtaStatus::ResourceLimit
                            : impl_->platform_status;
}

const OtaJournalRecord &ProductionOtaBootGuard::journal() const {
    static OtaJournalRecord unavailable = {};
    return impl_ == nullptr ? unavailable : impl_->journal;
}

bool ProductionOtaBootGuard::terminalObservation(
    OtaBootObservation &output
) const {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (impl_ == nullptr || !impl_->terminal_observation_valid ||
        impl_->runtime_faulted) return false;
    output = impl_->terminal_observation;
    return true;
}

bool ProductionOtaBootGuard::prepareFreshMaintenanceObservationPlatform(
    EspOtaCoordinatorPlatform &platform
) {
    if (impl_ == nullptr || !impl_->maintenance_ready ||
        impl_->runtime_faulted || impl_->image_read_workspace_borrowed) {
        return false;
    }
    return platform.bindImageReadWorkspace(
        impl_->image_read_workspace, sizeof(impl_->image_read_workspace),
        &impl_->image_read_workspace_borrowed);
}

} // namespace production
} // namespace rangelink

#endif

#if defined(RANGELINK_NATIVE_TESTING) && !defined(ARDUINO_ARCH_ESP32)

namespace rangelink {
namespace production {
namespace {

struct NativeOtaBootGuardReleaseFields {
    OtaJournalRecord journal;
    OtaBootObservation terminal_observation;
    uint8_t secret_canary[64];
    PlatformOtaStatus platform_status;
    bool runtime_healthy;
    bool maintenance_ready;
    bool rescue_validation_write_ready;
    bool terminal_observation_valid;
    bool runtime_faulted;
    bool image_read_workspace_borrowed;
    alignas(uint32_t) uint32_t begin_active;

    NativeOtaBootGuardReleaseFields()
        : journal{}, terminal_observation{}, secret_canary{},
          platform_status(PlatformOtaStatus::Idle), runtime_healthy(false),
          maintenance_ready(false), rescue_validation_write_ready(false),
          terminal_observation_valid(false), runtime_faulted(false),
          image_read_workspace_borrowed(false), begin_active(0) {
        initializeOtaJournalNone(journal);
        memset(secret_canary, 0xA5, sizeof(secret_canary));
    }

    ~NativeOtaBootGuardReleaseFields() {
        // Prove that the allocation backend scrubs after, rather than relying
        // on, a cooperative payload destructor.
        memset(secret_canary, 0x5A, sizeof(secret_canary));
    }
};

} // namespace

struct ProductionOtaBootGuard::Impl final
    : NativeOtaBootGuardReleaseFields {
    uint8_t opaque_owner[
        kProductionOtaBootGuardOwnedBytes -
        sizeof(NativeOtaBootGuardReleaseFields)];

    Impl() : NativeOtaBootGuardReleaseFields{}, opaque_owner{} {}
};

ProductionOtaBootGuard::ProductionOtaBootGuard()
    : impl_(nullptr), lifecycle_state_(kOtaBootGuardLifecycleUnbegun) {
    static_assert(sizeof(Impl) == kProductionOtaBootGuardOwnedBytes,
                  "native OTA boot-guard owner must match production bytes");
}

ProductionOtaBootGuard::~ProductionOtaBootGuard() {
    Impl *const prior = impl_;
    impl_ = nullptr;
    __atomic_store_n(
        &lifecycle_state_, kOtaBootGuardLifecycleReleased,
        __ATOMIC_RELEASE);
    if (prior == nullptr) return;
    prior->~Impl();
    releaseOtaBootGuardStorage(prior, sizeof(Impl));
}

bool ProductionOtaBootGuard::beginReleaseLifecycleForTesting(
    PlatformOtaBootTerminalKind terminal_kind,
    bool operation_active,
    bool image_read_workspace_borrowed
) {
    if (terminal_kind == PlatformOtaBootTerminalKind::None) return false;
    void *const storage = claimOtaBootGuardBeginStorage(
        lifecycle_state_, sizeof(Impl), alignof(Impl));
    if (storage == nullptr) return false;
    impl_ = new (storage) Impl();
    impl_->runtime_healthy =
        terminal_kind == PlatformOtaBootTerminalKind::NormalRuntime;
    impl_->maintenance_ready =
        terminal_kind == PlatformOtaBootTerminalKind::RescueMaintenance;
    impl_->rescue_validation_write_ready =
        terminal_kind == PlatformOtaBootTerminalKind::RescueValidationWrite;
    impl_->terminal_observation_valid = true;
    impl_->runtime_faulted = false;
    impl_->image_read_workspace_borrowed = image_read_workspace_borrowed;
    impl_->begin_active = operation_active ? UINT32_C(1) : UINT32_C(0);
    impl_->platform_status = PlatformOtaStatus::Ok;
    CryptoProvider::secureZero(
        &impl_->terminal_observation, sizeof(impl_->terminal_observation));
    impl_->terminal_observation.current_boot_session_nonce = UINT64_C(1);
    memset(impl_->secret_canary, 0xA5, sizeof(impl_->secret_canary));
    publishOtaBootGuardBeginFinished(lifecycle_state_);
    return true;
}

void ProductionOtaBootGuard::clearReleaseBlockersForTesting() {
    if (impl_ == nullptr) return;
    impl_->image_read_workspace_borrowed = false;
    __atomic_store_n(&impl_->begin_active, UINT32_C(0), __ATOMIC_RELEASE);
}

ProductionOtaBootGuardReleaseStatus ProductionOtaBootGuard::releaseImpl(
    ProductionOtaBootGuardReleaseMode mode
) {
    return releaseOtaBootGuardOwnedStorage(
        impl_, lifecycle_state_, mode,
        [](Impl *prior) { prior->~Impl(); });
}

ProductionOtaBootGuardReleaseStatus
ProductionOtaBootGuard::releaseAfterNormalRuntimeHandoff() {
    return releaseImpl(
        ProductionOtaBootGuardReleaseMode::NormalRuntimeHandoff);
}

ProductionOtaBootGuardReleaseStatus ProductionOtaBootGuard::
releaseAfterRescueValidationWriteAuthorizationConsumed() {
    return releaseImpl(
        ProductionOtaBootGuardReleaseMode::
            RescueValidationWriteAuthorizationConsumed);
}

ProductionOtaBootGuardReleaseStatus ProductionOtaBootGuard::
releaseRescueValidationWriteAfterConsumeForTesting() {
    return releaseAfterRescueValidationWriteAuthorizationConsumed();
}

bool ProductionOtaBootGuard::healthy() const {
    return impl_ != nullptr && impl_->runtime_healthy &&
        !impl_->runtime_faulted;
}

bool ProductionOtaBootGuard::maintenanceReady() const {
    return impl_ != nullptr && impl_->maintenance_ready &&
        !impl_->runtime_faulted;
}

bool ProductionOtaBootGuard::rescueValidationWriteReady() const {
    return impl_ != nullptr && impl_->rescue_validation_write_ready &&
        !impl_->runtime_healthy && !impl_->maintenance_ready &&
        !impl_->runtime_faulted;
}

bool ProductionOtaBootGuard::faulted() const {
    return impl_ == nullptr || impl_->runtime_faulted;
}

PlatformOtaStatus ProductionOtaBootGuard::status() const {
    return impl_ == nullptr ? PlatformOtaStatus::ResourceLimit
                            : impl_->platform_status;
}

const OtaJournalRecord &ProductionOtaBootGuard::journal() const {
    static OtaJournalRecord unavailable = {};
    return impl_ == nullptr ? unavailable : impl_->journal;
}

bool ProductionOtaBootGuard::terminalObservation(
    OtaBootObservation &output
) const {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (impl_ == nullptr || !impl_->terminal_observation_valid ||
        impl_->runtime_faulted) return false;
    output = impl_->terminal_observation;
    return true;
}

} // namespace production
} // namespace rangelink

#endif
