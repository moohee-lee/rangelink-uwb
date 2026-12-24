#include "test_support.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/signed_ota.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

bool testSignedOtaManifestAndBootConfirmation() {
    const uint8_t image[] = {
        0xE9, 0x04, 0x02, 0x20, 0xAA, 0x55, 0x11, 0x22,
        0x33, 0x44, 0x77, 0x88, 0x90, 0xAB, 0xCD, 0xEF,
    };
    uint8_t private_key[32] = {};
    uint8_t public_key[65] = {};
    RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(private_key, public_key), CryptoStatus::Ok);

    OtaManifest manifest = {};
    manifest.board_id = fixedValue<FixedBytes<16>>(1);
    manifest.product_id = fixedValue<FixedBytes<16>>(2);
    manifest.software_version = 11;
    manifest.secure_version = 4;
    manifest.target_partition = OtaPartition::Ota1;
    manifest.production_profile = true;
    manifest.image_size = sizeof(image);
    const ByteSpan image_span = {image, sizeof(image)};
    RL_CHECK_EQ(CryptoProvider::sha256(&image_span, 1, manifest.image_digest), CryptoStatus::Ok);
    uint8_t tbs[kOtaManifestTbsBytes] = {};
    RL_CHECK_EQ(encodeOtaManifestTbs(manifest, tbs), OtaStatus::Ok);
    static const uint8_t domain[] = "RangeLink-v2/ota-manifest-signature";
    const ByteSpan signed_parts[] = {
        {domain, sizeof(domain) - 1U},
        {tbs, sizeof(tbs)},
    };
    RL_CHECK_EQ(CryptoProvider::p256SignRawLowS(
                    private_key, signed_parts, 2, manifest.signature), CryptoStatus::Ok);

    uint8_t encoded[kOtaManifestBytes] = {};
    RL_CHECK_EQ(encodeOtaManifest(manifest, encoded), OtaStatus::Ok);
    OtaManifest decoded = {};
    RL_CHECK_EQ(decodeOtaManifest(encoded, sizeof(encoded), decoded), OtaStatus::Ok);
    RL_CHECK_EQ(decoded.software_version, 11U);
    RL_CHECK_EQ(decoded.target_partition, OtaPartition::Ota1);

    OtaVerificationContext context = {};
    context.board_id = manifest.board_id;
    context.product_id = manifest.product_id;
    memcpy(context.ota_public_key, public_key, sizeof(public_key));
    context.installed_software_version = 10;
    context.minimum_secure_version = 3;
    context.inactive_partition = OtaPartition::Ota1;
    context.ota_key_provisioned = true;
    RL_CHECK_EQ(verifyOtaManifest(decoded, image, sizeof(image), context), OtaStatus::Ok);

    decoded.signature[0] ^= 1U;
    RL_CHECK_EQ(verifyOtaManifest(decoded, image, sizeof(image), context),
                OtaStatus::SignatureInvalid);
    decoded.signature[0] ^= 1U;
    uint8_t modified_image[sizeof(image)] = {};
    memcpy(modified_image, image, sizeof(image));
    modified_image[3] ^= 1U;
    RL_CHECK_EQ(verifyOtaManifest(decoded, modified_image, sizeof(modified_image), context),
                OtaStatus::DigestMismatch);
    context.installed_software_version = 11;
    RL_CHECK_EQ(verifyOtaManifest(decoded, image, sizeof(image), context),
                OtaStatus::DowngradeDenied);
    context.installed_software_version = 10;
    context.inactive_partition = OtaPartition::Ota0;
    RL_CHECK_EQ(verifyOtaManifest(decoded, image, sizeof(image), context),
                OtaStatus::WrongPartition);
    context.inactive_partition = OtaPartition::Ota1;

    PersistentState state = {};
    initializeEmptyState(state, 7);
    state.provisioning.ota_key_provisioned = true;
    memcpy(state.provisioning.ota_public_key, public_key, sizeof(public_key));
    state.provisioning.installed_software_version = 10;
    state.provisioning.minimum_secure_version = 3;
    RL_CHECK_EQ(stageOtaPending(state, decoded), OtaStatus::Ok);
    RL_CHECK_EQ(confirmOtaBoot(state, OtaPartition::Ota1, 11, 4,
                              decoded.image_digest, true, false),
                OtaStatus::HealthGateFailed);
    RL_CHECK(state.provisioning.ota_pending_confirmation);
    RL_CHECK_EQ(confirmOtaBoot(state, OtaPartition::Ota0, 11, 4,
                              decoded.image_digest, true, true),
                OtaStatus::PendingMismatch);
    RL_CHECK_EQ(confirmOtaBoot(state, OtaPartition::Ota1, 11, 4,
                              decoded.image_digest, true, true), OtaStatus::Ok);
    RL_CHECK_EQ(state.provisioning.installed_software_version, 11U);
    RL_CHECK_EQ(state.provisioning.minimum_secure_version, 4U);
    RL_CHECK(!state.provisioning.ota_pending_confirmation);

    CryptoProvider::secureZero(private_key, sizeof(private_key));
    clearPersistentState(state);
    return true;
}
