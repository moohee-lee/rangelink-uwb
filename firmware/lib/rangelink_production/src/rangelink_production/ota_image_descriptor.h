#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/signed_ota.h"

namespace rangelink {
namespace production {

constexpr uint16_t kOtaImageDescriptorSchemaVersion = 1;
constexpr size_t kOtaImageDescriptorBytes = 64;

struct OtaImageDescriptor {
    OtaImageRole role;
    uint16_t reader_abi;
    uint16_t writer_schema;
    uint32_t readable_schema_mask;
    uint16_t journal_abi;
    uint16_t authority_abi;
    uint32_t feature_mask;
    uint64_t software_version;
    uint32_t secure_version;
    uint8_t product_id[16];
};

enum class OtaImageDescriptorStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    InvalidEncoding,
    UnsupportedSchema,
    InvalidCapability,
};

OtaImageDescriptorStatus encodeOtaImageDescriptor(
    const OtaImageDescriptor &descriptor,
    uint8_t output[kOtaImageDescriptorBytes]
);
OtaImageDescriptorStatus decodeOtaImageDescriptor(
    const uint8_t *input,
    size_t length,
    OtaImageDescriptor &descriptor
);
bool otaImageDescriptorMatchesManifest(
    const OtaImageDescriptor &descriptor,
    const OtaManifestV2 &manifest
);
bool otaImageDescriptorsEqual(
    const OtaImageDescriptor &left,
    const OtaImageDescriptor &right
);
bool otaImageRoleAllowsNormalRuntime(OtaImageRole role);

#if defined(ARDUINO_ARCH_ESP32)
// Referencing this symbol keeps the exact wire descriptor in the linked app
// image so offline flash evidence can find and validate it after OTA write.
const uint8_t *compiledOtaImageDescriptorBytes();
#endif

} // namespace production
} // namespace rangelink
