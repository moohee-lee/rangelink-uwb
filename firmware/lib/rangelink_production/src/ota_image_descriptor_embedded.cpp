#include "rangelink_production/ota_image_descriptor.h"

#if defined(ARDUINO_ARCH_ESP32)

#include "sdkconfig.h"

#if !defined(RANGELINK_OTA_IMAGE_ROLE) || \
    !defined(RANGELINK_OTA_READER_ABI) || \
    !defined(RANGELINK_OTA_WRITER_SCHEMA) || \
    !defined(RANGELINK_OTA_READABLE_SCHEMA_MASK) || \
    !defined(RANGELINK_OTA_JOURNAL_ABI) || \
    !defined(RANGELINK_OTA_AUTHORITY_ABI) || \
    !defined(RANGELINK_OTA_FEATURE_MASK) || \
    !defined(RANGELINK_OTA_SOFTWARE_VERSION) || \
    !defined(RANGELINK_OTA_SECURE_VERSION)
#error "Production OTA image contract build macros are required"
#endif

#if !defined(RANGELINK_INTEGRATION) && !CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK
#error "Production images require ESP-IDF app anti-rollback metadata"
#endif

#if !defined(RANGELINK_INTEGRATION) && \
    RANGELINK_OTA_SECURE_VERSION != CONFIG_BOOTLOADER_APP_SECURE_VERSION
#error "RLIC secure version must equal ESP app descriptor secure version"
#endif

#if RANGELINK_OTA_READER_ABI != 5 || \
    RANGELINK_OTA_JOURNAL_ABI != 1 || \
    RANGELINK_OTA_AUTHORITY_ABI != 1 || \
    RANGELINK_OTA_FEATURE_MASK != 0
#error "Unsupported current RangeLink OTA ABI/feature build contract"
#endif

#if RANGELINK_OTA_IMAGE_ROLE == 1
#if RANGELINK_OTA_WRITER_SCHEMA != 4 || \
    RANGELINK_OTA_READABLE_SCHEMA_MASK != 0x18
#error "Compatibility image build contract must be writer-v4/read-v3+v4"
#endif
#elif RANGELINK_OTA_IMAGE_ROLE == 2
#if RANGELINK_OTA_WRITER_SCHEMA != 4 || \
    RANGELINK_OTA_READABLE_SCHEMA_MASK != 0x38
#error "Rescue image build contract must be writer-v4/read-v3+v4+v5"
#endif
#elif RANGELINK_OTA_IMAGE_ROLE == 3
#if RANGELINK_OTA_WRITER_SCHEMA != 5 || \
    RANGELINK_OTA_READABLE_SCHEMA_MASK != 0x30
#error "V5 operational image build contract must be writer-v5/read-v4+v5"
#endif
#else
#error "Unsupported production OTA image role"
#endif

#define RL_BE16_BYTES(value) \
    static_cast<uint8_t>((static_cast<uint16_t>(value) >> 8U) & 0xFFU), \
    static_cast<uint8_t>(static_cast<uint16_t>(value) & 0xFFU)
#define RL_BE32_BYTES(value) \
    static_cast<uint8_t>((static_cast<uint32_t>(value) >> 24U) & 0xFFU), \
    static_cast<uint8_t>((static_cast<uint32_t>(value) >> 16U) & 0xFFU), \
    static_cast<uint8_t>((static_cast<uint32_t>(value) >> 8U) & 0xFFU), \
    static_cast<uint8_t>(static_cast<uint32_t>(value) & 0xFFU)
#define RL_BE64_BYTES(value) \
    static_cast<uint8_t>((static_cast<uint64_t>(value) >> 56U) & 0xFFU), \
    static_cast<uint8_t>((static_cast<uint64_t>(value) >> 48U) & 0xFFU), \
    static_cast<uint8_t>((static_cast<uint64_t>(value) >> 40U) & 0xFFU), \
    static_cast<uint8_t>((static_cast<uint64_t>(value) >> 32U) & 0xFFU), \
    static_cast<uint8_t>((static_cast<uint64_t>(value) >> 24U) & 0xFFU), \
    static_cast<uint8_t>((static_cast<uint64_t>(value) >> 16U) & 0xFFU), \
    static_cast<uint8_t>((static_cast<uint64_t>(value) >> 8U) & 0xFFU), \
    static_cast<uint8_t>(static_cast<uint64_t>(value) & 0xFFU)

namespace rangelink {
namespace production {
namespace {

__attribute__((used, aligned(4), section(".rodata.rangelink_ota_contract")))
const uint8_t kCompiledOtaImageDescriptor[kOtaImageDescriptorBytes] = {
    'R', 'L', 'I', 'C',
    RL_BE16_BYTES(kOtaImageDescriptorSchemaVersion),
    RL_BE16_BYTES(kOtaImageDescriptorBytes),
    static_cast<uint8_t>(RANGELINK_OTA_IMAGE_ROLE), 0,
    RL_BE16_BYTES(RANGELINK_OTA_READER_ABI),
    RL_BE16_BYTES(RANGELINK_OTA_WRITER_SCHEMA),
    RL_BE16_BYTES(RANGELINK_OTA_JOURNAL_ABI),
    RL_BE16_BYTES(RANGELINK_OTA_AUTHORITY_ABI),
    RL_BE32_BYTES(RANGELINK_OTA_FEATURE_MASK),
    RL_BE32_BYTES(RANGELINK_OTA_READABLE_SCHEMA_MASK),
    RL_BE64_BYTES(RANGELINK_OTA_SOFTWARE_VERSION),
    RL_BE32_BYTES(RANGELINK_OTA_SECURE_VERSION),
    // Must be byte-for-byte identical to kRangeLinkOtaProductId. Keeping the
    // literal here makes the linked wire image independent of C++ object layout.
    0x52, 0x4c, 0x32, 0x00, 0x45, 0x53, 0x50, 0x33,
    0x32, 0x57, 0x52, 0x56, 0x44, 0x57, 0x33, 0x4b,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};

} // namespace

const uint8_t *compiledOtaImageDescriptorBytes() {
    return kCompiledOtaImageDescriptor;
}

} // namespace production
} // namespace rangelink

#undef RL_BE16_BYTES
#undef RL_BE32_BYTES
#undef RL_BE64_BYTES

#endif
