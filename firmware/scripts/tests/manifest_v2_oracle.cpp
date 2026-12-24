#include <cstdio>
#include <cstring>

#include "rangelink_production/signed_ota.h"

int main() {
    using namespace rangelink::production;
    OtaManifestV2 manifest = {};
    std::memcpy(manifest.product_id.bytes, kRangeLinkOtaProductId,
                sizeof(manifest.product_id.bytes));
    manifest.software_version = 9;
    manifest.secure_version = 3;
    manifest.target_partition = OtaPartition::Ota1;
    manifest.production_profile = true;
    manifest.image_role = OtaImageRole::CompatibilityOperational;
    manifest.target_partition_address = 0x430000;
    manifest.target_partition_size = 0x400000;
    manifest.image_size = 8192;
    manifest.verified_image_length = 8192;
    for (size_t index = 0; index < sizeof(manifest.image_digest); ++index) {
        manifest.image_digest[index] = static_cast<uint8_t>(index);
    }
    manifest.reader_abi = 5;
    manifest.writer_schema = 4;
    manifest.readable_schema_mask = 0x18;
    manifest.journal_abi = 1;
    manifest.authority_abi = 1;
    manifest.feature_mask = 0;
    uint8_t encoded[kOtaManifestV2TbsBytes] = {};
    if (encodeOtaManifestV2Tbs(manifest, encoded) != OtaStatus::Ok) return 2;
    return std::fwrite(encoded, 1, sizeof(encoded), stdout) == sizeof(encoded)
        ? 0 : 3;
}
