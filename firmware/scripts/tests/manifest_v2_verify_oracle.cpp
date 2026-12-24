#include <cstdio>
#include <cstring>

#include "rangelink_production/signed_ota.h"

namespace {

bool readExact(const char *path, uint8_t *output, size_t length) {
    std::FILE *stream = std::fopen(path, "rb");
    if (stream == nullptr) return false;
    const bool ok = std::fread(output, 1, length, stream) == length &&
        std::fgetc(stream) == EOF;
    std::fclose(stream);
    return ok;
}

} // namespace

int main(int argc, char **argv) {
    using namespace rangelink::production;
    if (argc != 3) return 2;
    uint8_t encoded[kOtaManifestV2Bytes] = {};
    uint8_t public_key[65] = {};
    if (!readExact(argv[1], encoded, sizeof(encoded)) ||
        !readExact(argv[2], public_key, sizeof(public_key))) return 3;
    OtaManifestV2 manifest = {};
    if (decodeOtaManifestV2(encoded, sizeof(encoded), manifest) != OtaStatus::Ok) {
        return 4;
    }
    OtaV2VerificationContext context = {};
    context.base.board_id.bytes[0] = 1;
    std::memcpy(context.base.product_id.bytes, kRangeLinkOtaProductId,
                sizeof(context.base.product_id.bytes));
    std::memcpy(context.base.ota_public_key, public_key,
                sizeof(context.base.ota_public_key));
    context.base.installed_software_version = 8;
    context.base.minimum_secure_version = 3;
    context.base.inactive_partition = OtaPartition::Ota1;
    context.base.ota_key_provisioned = true;
    context.inactive_partition_address = 0x430000;
    context.inactive_partition_size = 0x400000;
    context.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::CompatibilityOperational);
    context.minimum_reader_abi = 5;
    context.required_journal_abi = 1;
    context.required_authority_abi = 1;
    context.allowed_feature_mask = 0;
    return verifyOtaManifestV2Authorization(manifest, context) == OtaStatus::Ok
        ? 0 : 5;
}
