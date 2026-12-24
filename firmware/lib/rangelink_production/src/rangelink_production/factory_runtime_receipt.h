#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

// This is the exact v1 runtime-receipt canonical-JSON TBS embedded in the
// outer verify_device_production_readback.py schema-2 evidence.  The receipt
// itself has no `schema` member and intentionally excludes boardSignatureHex.
// The signature preimage is:
//   kFactoryRuntimeReceiptSignatureDomain || encoded_tbs_with_final_newline
constexpr char kFactoryRuntimeReceiptSignatureDomain[] =
    "RangeLink-v2/post-lock-runtime-acceptance-v1";
constexpr size_t kFactoryRuntimeReceiptTbsMaximumBytes = 2048;
constexpr uint32_t kFactoryRuntimeReceiptSchemaVersion = 1;

enum class FactoryRuntimeOtaState : uint8_t {
    Invalid = 0,
    Valid = 1,
};

enum FactoryRuntimeSecurityFlag : uint32_t {
    FactoryRuntimeDownloadCacheDisabled = UINT32_C(1) << 0,
    FactoryRuntimeDownloadDecryptDisabled = UINT32_C(1) << 1,
    FactoryRuntimeDownloadEncryptDisabled = UINT32_C(1) << 2,
    FactoryRuntimeFlashEncryptionEnabled = UINT32_C(1) << 3,
    FactoryRuntimeFlashEncryptionReleaseConfigurationValid = UINT32_C(1) << 4,
    FactoryRuntimeFlashEncryptionReleaseMode = UINT32_C(1) << 5,
    FactoryRuntimeJtagDisabled = UINT32_C(1) << 6,
    FactoryRuntimeNvsKeysLoaded = UINT32_C(1) << 7,
    FactoryRuntimeNvsKeysPartitionPresent = UINT32_C(1) << 8,
    FactoryRuntimeOtaNamespaceOpen = UINT32_C(1) << 9,
    FactoryRuntimeProtectedStateInitialized = UINT32_C(1) << 10,
    FactoryRuntimeProtectedStatePartitionPresent = UINT32_C(1) << 11,
    FactoryRuntimeSecureBootEnabled = UINT32_C(1) << 12,
    FactoryRuntimeSecureBootReleaseConfigurationValid = UINT32_C(1) << 13,
    FactoryRuntimeState5NamespaceOpen = UINT32_C(1) << 14,
    FactoryRuntimeStateNamespaceOpen = UINT32_C(1) << 15,
    FactoryRuntimeUartRomDownloadDisabled = UINT32_C(1) << 16,
};

constexpr uint32_t kFactoryRuntimeAllSecurityFlags =
    (UINT32_C(1) << 17) - 1U;

struct FactoryRuntimeReceiptInput {
    uint8_t board_id[16];
    uint8_t boot_nonce[32];
    uint8_t ceremony_id[32];
    uint8_t challenge_nonce[32];
    uint8_t release_json_sha256[32];
    uint8_t running_image_sha256[32];
    uint8_t runtime_transcript_sha256[32];
    // Canonical UTC seconds, exactly "YYYY-MM-DDTHH:MM:SSZ\0".
    char observed_at_utc[21];
    uint64_t boot_counter;
    uint64_t persistent_installed_software_version;
    uint32_t running_secure_version;
    uint32_t hardware_secure_floor;
    uint32_t persistent_minimum_secure_version;
    uint32_t hardware_security_flags;
    FactoryRuntimeOtaState running_ota_state;
    bool offline_health_passed;
};

enum class FactoryRuntimeReceiptStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    InvalidIdentity,
    InvalidTime,
    InvalidSecureVersion,
    IncompleteHardwareSecurity,
    ResourceLimit,
};

FactoryRuntimeReceiptStatus validateFactoryRuntimeReceipt(
    const FactoryRuntimeReceiptInput &input
);

// Writes the exact newline-terminated canonical JSON TBS.  No heap allocation,
// signing, storage, or platform I/O is performed.
FactoryRuntimeReceiptStatus encodeFactoryRuntimeReceiptTbs(
    const FactoryRuntimeReceiptInput &input,
    uint8_t *output,
    size_t output_capacity,
    size_t &output_length
);

} // namespace production
} // namespace rangelink
