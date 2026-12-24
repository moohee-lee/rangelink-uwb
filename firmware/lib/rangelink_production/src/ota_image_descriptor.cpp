#include "rangelink_production/ota_image_descriptor.h"

#include <string.h>

#include "rangelink_production/byte_order.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kDescriptorMagic[4] = {'R', 'L', 'I', 'C'};

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool fieldsValid(const OtaImageDescriptor &descriptor) {
    const bool valid_role =
        descriptor.role == OtaImageRole::CompatibilityOperational ||
        descriptor.role == OtaImageRole::V5RescueMigrator ||
        descriptor.role == OtaImageRole::V5Operational;
    return valid_role && otaImageRoleContractValid(
        descriptor.role, descriptor.reader_abi, descriptor.writer_schema,
        descriptor.readable_schema_mask, descriptor.journal_abi,
        descriptor.authority_abi, descriptor.feature_mask) &&
        descriptor.software_version != 0 && descriptor.secure_version != 0 &&
        !bytesAreZero(descriptor.product_id, sizeof(descriptor.product_id));
}

} // namespace

OtaImageDescriptorStatus encodeOtaImageDescriptor(
    const OtaImageDescriptor &descriptor,
    uint8_t output[kOtaImageDescriptorBytes]
) {
    if (output == nullptr) return OtaImageDescriptorStatus::InvalidArgument;
    if (!fieldsValid(descriptor)) {
        return OtaImageDescriptorStatus::InvalidCapability;
    }
    memset(output, 0, kOtaImageDescriptorBytes);
    memcpy(output, kDescriptorMagic, sizeof(kDescriptorMagic));
    writeBe16(output + 4, kOtaImageDescriptorSchemaVersion);
    writeBe16(output + 6, static_cast<uint16_t>(kOtaImageDescriptorBytes));
    output[8] = static_cast<uint8_t>(descriptor.role);
    writeBe16(output + 10, descriptor.reader_abi);
    writeBe16(output + 12, descriptor.writer_schema);
    writeBe16(output + 14, descriptor.journal_abi);
    writeBe16(output + 16, descriptor.authority_abi);
    writeBe32(output + 18, descriptor.feature_mask);
    writeBe32(output + 22, descriptor.readable_schema_mask);
    writeBe64(output + 26, descriptor.software_version);
    writeBe32(output + 34, descriptor.secure_version);
    memcpy(output + 38, descriptor.product_id, sizeof(descriptor.product_id));
    return OtaImageDescriptorStatus::Ok;
}

OtaImageDescriptorStatus decodeOtaImageDescriptor(
    const uint8_t *input,
    size_t length,
    OtaImageDescriptor &descriptor
) {
    memset(&descriptor, 0, sizeof(descriptor));
    if (input == nullptr) return OtaImageDescriptorStatus::InvalidArgument;
    if (length != kOtaImageDescriptorBytes ||
        memcmp(input, kDescriptorMagic, sizeof(kDescriptorMagic)) != 0 ||
        readBe16(input + 6) != kOtaImageDescriptorBytes || input[9] != 0 ||
        input[54] != 0 || input[55] != 0 || input[56] != 0 ||
        input[57] != 0 || input[58] != 0 || input[59] != 0 ||
        input[60] != 0 || input[61] != 0 || input[62] != 0 ||
        input[63] != 0) {
        return OtaImageDescriptorStatus::InvalidEncoding;
    }
    if (readBe16(input + 4) != kOtaImageDescriptorSchemaVersion) {
        return OtaImageDescriptorStatus::UnsupportedSchema;
    }
    descriptor.role = static_cast<OtaImageRole>(input[8]);
    descriptor.reader_abi = readBe16(input + 10);
    descriptor.writer_schema = readBe16(input + 12);
    descriptor.journal_abi = readBe16(input + 14);
    descriptor.authority_abi = readBe16(input + 16);
    descriptor.feature_mask = readBe32(input + 18);
    descriptor.readable_schema_mask = readBe32(input + 22);
    descriptor.software_version = readBe64(input + 26);
    descriptor.secure_version = readBe32(input + 34);
    memcpy(descriptor.product_id, input + 38, sizeof(descriptor.product_id));
    return fieldsValid(descriptor) ? OtaImageDescriptorStatus::Ok
                                   : OtaImageDescriptorStatus::InvalidCapability;
}

bool otaImageDescriptorMatchesManifest(
    const OtaImageDescriptor &descriptor,
    const OtaManifestV2 &manifest
) {
    return fieldsValid(descriptor) && descriptor.role == manifest.image_role &&
        descriptor.reader_abi == manifest.reader_abi &&
        descriptor.writer_schema == manifest.writer_schema &&
        descriptor.readable_schema_mask == manifest.readable_schema_mask &&
        descriptor.journal_abi == manifest.journal_abi &&
        descriptor.authority_abi == manifest.authority_abi &&
        descriptor.feature_mask == manifest.feature_mask &&
        descriptor.software_version == manifest.software_version &&
        descriptor.secure_version == manifest.secure_version &&
        memcmp(descriptor.product_id, manifest.product_id.bytes,
               sizeof(descriptor.product_id)) == 0;
}

bool otaImageDescriptorsEqual(
    const OtaImageDescriptor &left,
    const OtaImageDescriptor &right
) {
    return fieldsValid(left) && fieldsValid(right) &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.software_version == right.software_version &&
        left.secure_version == right.secure_version &&
        memcmp(left.product_id, right.product_id,
               sizeof(left.product_id)) == 0;
}

bool otaImageRoleAllowsNormalRuntime(OtaImageRole role) {
    return role == OtaImageRole::CompatibilityOperational ||
        role == OtaImageRole::V5Operational;
}

} // namespace production
} // namespace rangelink
