#include "rangelink_production/platform_security.h"

#include <string.h>

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_efuse.h>
#include <esp_efuse_table.h>
#include <esp_chip_info.h>
#include <esp_flash_encrypt.h>
#include <esp_mac.h>
#include <esp_partition.h>
#include <esp_secure_boot.h>
#include <nvs.h>
#include <nvs_flash.h>
#include <mbedtls/ecp.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/product_trust_anchor.h"

namespace rangelink {
namespace production {
namespace {

constexpr char kProtectedPartitionLabel[] = "rangelink";
constexpr char kNvsKeysPartitionLabel[] = "nvs_keys";
constexpr char kStateNamespace[] = "state";
constexpr char kOtaNamespace[] = "ota";
constexpr char kState5Namespace[] = "state5";
constexpr char kStateSlotNames[2][8] = {"state_a", "state_b"};
constexpr char kOtaSlotNames[2][8] = {"ota_a", "ota_b"};
constexpr char kCapsuleSlotNames[2][8] = {"cap_a", "cap_b"};
constexpr char kAuthoritySlotNames[2][8] = {"root_a", "root_b"};
constexpr char kAuthorityCommitSlotNames[2][8] = {"cut_a", "cut_b"};
constexpr char kLifecycleSlotNames[2][8] = {"life_a", "life_b"};
constexpr char kLegacyBridgeSlotNames[2][8] = {"brg_a", "brg_b"};
constexpr char kOperationalIntentSlotNames[2][8] = {"op_a", "op_b"};
constexpr char kLanReceiptSlotNames[2][8] = {"lanr_a", "lanr_b"};
constexpr char kFactoryIdentitySlotNames[2][8] = {"fib_a", "fib_b"};
constexpr char kControllerRotationSlotNames[2][8] = {"ctrl_a", "ctrl_b"};
constexpr char kOwnerRecoverySlotNames[2][8] = {"own_a", "own_b"};
constexpr char kTlsIdentityRotationSlotNames[2][8] = {"tlsr_a", "tlsr_b"};
constexpr char kTlsIdentityCredentialSlotNames[2][8] = {"tlsc_a", "tlsc_b"};
constexpr char kWifiCredentialJournalSlotNames[2][8] = {"wfj_a", "wfj_b"};
constexpr char kWifiCredentialSlotNames[2][8] = {"wfc_a", "wfc_b"};
constexpr char kWifiSetupSecretName[] = "wap_psk";
constexpr char kTrustedTimeAnchorSlotNames[2][8] = {"time_a", "time_b"};

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate != 0;
}

int probeRandom(void *, unsigned char *output, size_t length) {
    return CryptoProvider::randomBytes(output, length) == CryptoStatus::Ok
        ? 0 : -1;
}

bool validP256PublicKey(const uint8_t key[kP256PublicKeyBytes]) {
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    const bool valid =
        mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
        mbedtls_ecp_point_read_binary(
            &group, &point, key, kP256PublicKeyBytes) == 0 &&
        mbedtls_ecp_check_pubkey(&group, &point) == 0;
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return valid;
}

bool hashOne(const uint8_t *value, size_t length, uint8_t output[32]) {
    if (value == nullptr || length == 0 || output == nullptr) return false;
    const ByteSpan span = {value, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

bool hashP256Spki(
    const uint8_t public_key[kP256PublicKeyBytes],
    uint8_t output[32]
) {
    // Canonical DER SubjectPublicKeyInfo prefix for id-ecPublicKey + prime256v1,
    // followed by the exact 65-byte uncompressed SEC1 point.
    static const uint8_t kP256SpkiPrefix[] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00,
    };
    if (!validP256PublicKey(public_key)) return false;
    const ByteSpan parts[] = {
        {kP256SpkiPrefix, sizeof(kP256SpkiPrefix)},
        {public_key, kP256PublicKeyBytes},
    };
    return CryptoProvider::sha256(parts, 2, output) == CryptoStatus::Ok;
}

bool x509TimeToEpochMs(
    const mbedtls_x509_time &value,
    uint64_t &epoch_ms
) {
    epoch_ms = 0;
    if (value.year < 1970 || value.year > 9999 || value.mon < 1 ||
        value.mon > 12 || value.day < 1 || value.day > 31 ||
        value.hour < 0 || value.hour > 23 || value.min < 0 ||
        value.min > 59 || value.sec < 0 || value.sec > 60) {
        return false;
    }
    // Gregorian civil date to days since 1970-01-01, independent of libc
    // timezone state. Leap-second 60 is clamped to the last represented
    // second; certificate validity is second-granular.
    int64_t year = value.year;
    const unsigned month = static_cast<unsigned>(value.mon);
    const unsigned day = static_cast<unsigned>(value.day);
    year -= month <= 2U ? 1 : 0;
    const int64_t era = (year >= 0 ? year : year - 399) / 400;
    const unsigned year_of_era = static_cast<unsigned>(year - era * 400);
    const unsigned adjusted_month = month > 2U ? month - 3U : month + 9U;
    const unsigned day_of_year =
        (153U * adjusted_month + 2U) / 5U + day - 1U;
    const unsigned day_of_era = year_of_era * 365U + year_of_era / 4U -
        year_of_era / 100U + day_of_year;
    const int64_t days = era * 146097 + static_cast<int64_t>(day_of_era) -
        719468;
    if (days < 0) return false;
    const uint64_t seconds = static_cast<uint64_t>(days) * 86400U +
        static_cast<uint64_t>(value.hour) * 3600U +
        static_cast<uint64_t>(value.min) * 60U +
        static_cast<uint64_t>(value.sec > 59 ? 59 : value.sec);
    if (seconds > UINT64_MAX / 1000U) return false;
    epoch_ms = seconds * 1000U;
    return true;
}

bool buildFactoryIdentityObservation(
    const PersistentState &state,
    FactoryIdentityObservation &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    const PersistentProvisioning &provisioning = state.provisioning;
    if (!provisioning.board_identity_provisioned ||
        !provisioning.tls_identity_provisioned ||
        !state.pairing.claim_code_provisioned ||
        provisioning.tls_certificate_length == 0 ||
        provisioning.tls_certificate_length >
            sizeof(provisioning.tls_certificate_der) ||
        esp_efuse_mac_get_default(output.efuse_mac) != ESP_OK) {
        return false;
    }
    memcpy(output.board_id, provisioning.board_id.bytes, sizeof(output.board_id));
    esp_chip_info_t chip = {};
    esp_chip_info(&chip);
    output.wafer_version_major = chip.revision;
    output.coding_scheme = static_cast<uint32_t>(
        esp_efuse_get_coding_scheme(EFUSE_BLK1));
    if (!computeFactoryChipIdentitySha256(
            output.efuse_mac, output.wafer_version_major,
            output.coding_scheme, output.chip_identity_sha256) ||
        !hashP256Spki(
            provisioning.board_identity_public_key,
            output.board_identity_spki_sha256)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }
    // The current BLE identity is the same board P-256 identity. A future
    // independent BLE key must change both the ledger and this observation.
    memcpy(output.ble_identity_spki_sha256,
           output.board_identity_spki_sha256,
           sizeof(output.ble_identity_spki_sha256));
    if (!hashOne(
            provisioning.tls_certificate_der,
            provisioning.tls_certificate_length,
            output.tls_certificate_sha256)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }

    mbedtls_x509_crt certificate;
    mbedtls_x509_crt_init(&certificate);
    const int parsed = mbedtls_x509_crt_parse_der(
        &certificate, provisioning.tls_certificate_der,
        provisioning.tls_certificate_length);
    size_t serial_offset = 0;
    if (parsed == 0) {
        while (serial_offset + 1U < certificate.serial.len &&
               certificate.serial.p[serial_offset] == 0) {
            ++serial_offset;
        }
    }
    const bool certificate_exact = parsed == 0 && certificate.next == nullptr &&
        certificate.raw.len == provisioning.tls_certificate_length &&
        certificate.pk_raw.p != nullptr && certificate.pk_raw.len != 0 &&
        certificate.serial.p != nullptr && certificate.serial.len > serial_offset &&
        hashOne(certificate.pk_raw.p, certificate.pk_raw.len,
                output.tls_spki_sha256) &&
        hashOne(certificate.serial.p + serial_offset,
                certificate.serial.len - serial_offset,
                output.tls_serial_sha256);
    mbedtls_x509_crt_free(&certificate);
    if (!certificate_exact) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }
    memcpy(output.pairing_credential_id,
           state.pairing.claim_credential_id.bytes,
           sizeof(output.pairing_credential_id));

    // ESP32 release-mode encryption keys are intentionally non-exporting, and
    // the owner recovery key remains offline. Their digests stay authenticated
    // in `binding`; they are not copied into this observation and presented as
    // independently measured facts.
    return true;
}

void closeHandle(uint32_t &handle) {
    if (handle != 0) nvs_close(static_cast<nvs_handle_t>(handle));
    handle = 0;
}

bool readBlob(
    uint32_t handle,
    const char *key,
    uint8_t *output,
    size_t capacity,
    size_t &length,
    bool &not_found,
    bool &resource_limit
) {
    length = 0;
    not_found = false;
    resource_limit = false;
    if (handle == 0 || key == nullptr || output == nullptr) return false;
    size_t required = 0;
    esp_err_t result = nvs_get_blob(
        static_cast<nvs_handle_t>(handle), key, nullptr, &required);
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        not_found = true;
        return true;
    }
    if (result != ESP_OK) return false;
    if (required > capacity) {
        resource_limit = true;
        return false;
    }
    result = nvs_get_blob(
        static_cast<nvs_handle_t>(handle), key, output, &required);
    if (result != ESP_OK) return false;
    length = required;
    return true;
}

bool writeBlob(
    uint32_t handle,
    const char *key,
    const uint8_t *input,
    size_t length
) {
    if (handle == 0 || key == nullptr || input == nullptr || length == 0) {
        return false;
    }
    const nvs_handle_t nvs_handle = static_cast<nvs_handle_t>(handle);
    return nvs_set_blob(nvs_handle, key, input, length) == ESP_OK &&
        nvs_commit(nvs_handle) == ESP_OK;
}

} // namespace

OfflineSecurityProbeReport platformProbeOfflineSecurity(
    const HardwareSecurityStatus &hardware,
    const PersistentState &state
) {
    OfflineSecurityProbeReport report = {};
    const PersistentProvisioning &provisioning = state.provisioning;
    report.protected_store_ready = hardware.productionAuthorizationAllowed();
    report.identity_fields_complete =
        state.storage_generation != 0 && state.board_epoch != 0 &&
        provisioning.board_identity_provisioned &&
        provisioning.tls_identity_provisioned &&
        provisioning.ota_key_provisioned &&
        provisioning.wifi_security2_provisioned &&
        state.pairing.claim_code_provisioned &&
        bytesNonzero(provisioning.board_id.bytes,
                     sizeof(provisioning.board_id.bytes));

    static const uint8_t kKatInput[3] = {'a', 'b', 'c'};
    static const uint8_t kKatDigest[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    uint8_t digest[32] = {};
    const ByteSpan kat = {kKatInput, sizeof(kKatInput)};
    report.crypto_known_answer =
        CryptoProvider::sha256(&kat, 1, digest) == CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            digest, kKatDigest, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));

    static const uint8_t kPairProbeDomain[] =
        "RangeLink-v2/offline-board-key-pair-probe";
    const ByteSpan pair_probe = {
        kPairProbeDomain, sizeof(kPairProbeDomain) - 1U};
    uint8_t signature[kP256RawSignatureBytes] = {};
    report.board_key_pair_matches =
        validP256PublicKey(provisioning.board_identity_public_key) &&
        CryptoProvider::p256SignRawLowS(
            provisioning.board_identity_private_key,
            &pair_probe, 1, signature) == CryptoStatus::Ok &&
        CryptoProvider::p256VerifyRawLowS(
            provisioning.board_identity_public_key,
            &pair_probe, 1, signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(signature, sizeof(signature));

    const ByteSpan board_public = {
        provisioning.board_identity_public_key,
        sizeof(provisioning.board_identity_public_key)};
    report.board_fingerprint_matches =
        CryptoProvider::sha256(&board_public, 1, digest) == CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            digest, provisioning.board_identity_fingerprint,
            sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    report.ota_public_key_valid =
        validP256PublicKey(provisioning.ota_public_key);

    mbedtls_x509_crt certificate;
    mbedtls_pk_context private_key;
    mbedtls_x509_crt_init(&certificate);
    mbedtls_pk_init(&private_key);
    if (provisioning.tls_certificate_length != 0 &&
        provisioning.tls_certificate_length <=
            sizeof(provisioning.tls_certificate_der)) {
        report.tls_certificate_parsed = mbedtls_x509_crt_parse_der(
            &certificate, provisioning.tls_certificate_der,
            provisioning.tls_certificate_length) == 0;
    }
    if (provisioning.tls_private_key_length != 0 &&
        provisioning.tls_private_key_length <=
            sizeof(provisioning.tls_private_key_der)) {
        report.tls_private_key_parsed = mbedtls_pk_parse_key(
            &private_key, provisioning.tls_private_key_der,
            provisioning.tls_private_key_length, nullptr, 0,
            probeRandom, nullptr) == 0;
    }
    report.tls_key_pair_matches = report.tls_certificate_parsed &&
        report.tls_private_key_parsed &&
        mbedtls_pk_check_pair(
            &certificate.pk, &private_key, probeRandom, nullptr) == 0;
    ProductTrustAnchorView product_anchor = {};
    report.product_trust_anchor_valid =
        loadCompiledProductTrustAnchor(product_anchor) ==
            ProductTrustAnchorStatus::Ok;
    BoardTlsCertificateValidation tls_validation = {};
    if (report.product_trust_anchor_valid &&
        report.tls_certificate_parsed) {
        const ProductTrustAnchorStatus identity_status =
            validateBoardTlsCertificate(
                product_anchor,
                provisioning.tls_certificate_der,
                provisioning.tls_certificate_length,
                provisioning.board_id.bytes,
                false,
                tls_validation);
        const bool local_identity_only =
            identity_status == ProductTrustAnchorStatus::LocalIdentityOnly;
        report.tls_product_ca_path_matches =
            local_identity_only &&
            tls_validation.product_ca_profile_valid &&
            tls_validation.leaf_path_and_signature_valid &&
            tls_validation.leaf_profile_valid;
        report.tls_single_board_uri_san_matches =
            local_identity_only &&
            tls_validation.exact_single_board_uri_san;
    }
    CryptoProvider::secureZero(&tls_validation, sizeof(tls_validation));
    CryptoProvider::secureZero(&product_anchor, sizeof(product_anchor));
    mbedtls_pk_free(&private_key);
    mbedtls_x509_crt_free(&certificate);
    return report;
}

bool platformDescribeTlsIdentity(
    const uint8_t board_id[16],
    const uint8_t *certificate_der,
    size_t certificate_length,
    const uint8_t *private_key_der,
    size_t private_key_length,
    uint64_t generation,
    TlsIdentityDescriptor &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (board_id == nullptr || certificate_der == nullptr ||
        private_key_der == nullptr || generation == 0 ||
        certificate_length == 0 ||
        certificate_length > kPersistentTlsCertificateMaximumBytes ||
        private_key_length == 0 ||
        private_key_length > kPersistentTlsPrivateKeyMaximumBytes) {
        return false;
    }
    mbedtls_x509_crt certificate;
    mbedtls_pk_context private_key;
    mbedtls_x509_crt_init(&certificate);
    mbedtls_pk_init(&private_key);
    ProductTrustAnchorView anchor = {};
    BoardTlsCertificateValidation validation = {};
    const bool parsed =
        mbedtls_x509_crt_parse_der(
            &certificate, certificate_der, certificate_length) == 0 &&
        certificate.next == nullptr && certificate.raw.len == certificate_length &&
        mbedtls_pk_parse_key(
            &private_key, private_key_der, private_key_length,
            nullptr, 0, probeRandom, nullptr) == 0 &&
        mbedtls_pk_check_pair(
            &certificate.pk, &private_key, probeRandom, nullptr) == 0;
    const ProductTrustAnchorStatus trust_status = parsed &&
            loadCompiledProductTrustAnchor(anchor) == ProductTrustAnchorStatus::Ok
        ? validateBoardTlsCertificate(
            anchor, certificate_der, certificate_length, board_id,
            false, validation)
        : ProductTrustAnchorStatus::InvalidArgument;
    const bool trusted =
        trust_status == ProductTrustAnchorStatus::LocalIdentityOnly &&
        validation.product_ca_profile_valid &&
        validation.leaf_path_and_signature_valid &&
        validation.leaf_profile_valid &&
        validation.exact_single_board_uri_san;
    output.generation = generation;
    const bool described = trusted && certificate.pk_raw.p != nullptr &&
        certificate.pk_raw.len != 0 &&
        hashOne(certificate_der, certificate_length,
                output.certificate_sha256) &&
        hashOne(certificate.pk_raw.p, certificate.pk_raw.len,
                output.spki_sha256) &&
        hashOne(private_key_der, private_key_length,
                output.private_key_sha256) &&
        x509TimeToEpochMs(certificate.valid_from,
                          output.not_before_epoch_ms) &&
        x509TimeToEpochMs(certificate.valid_to,
                          output.not_after_epoch_ms) &&
        tlsIdentityDescriptorValid(output);
    CryptoProvider::secureZero(&validation, sizeof(validation));
    CryptoProvider::secureZero(&anchor, sizeof(anchor));
    mbedtls_pk_free(&private_key);
    mbedtls_x509_crt_free(&certificate);
    if (!described) CryptoProvider::secureZero(&output, sizeof(output));
    return described;
}

FactoryIdentityStatus platformLoadAndVerifyFactoryIdentity(
    FactoryIdentityBlobStore &store,
    const PersistentState &state,
    uint8_t *workspace,
    size_t workspace_capacity,
    FactoryIdentityBindingV1 &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    uint8_t authority[kP256PublicKeyBytes] = {};
    if (loadCompiledFactoryIdentityAuthorityPublicKey(authority) !=
            ProductTrustAnchorStatus::Ok) {
        return FactoryIdentityStatus::InvalidSignature;
    }
    FactoryIdentityStatus status = loadAndVerifyFactoryIdentityMirrors(
        store, authority, workspace, workspace_capacity, output);
    CryptoProvider::secureZero(authority, sizeof(authority));
    if (status != FactoryIdentityStatus::Verified) {
        return status;
    }
    FactoryIdentityObservation observation = {};
    if (!buildFactoryIdentityObservation(state, observation)) {
        status = FactoryIdentityStatus::HardwareIdentityMismatch;
    } else {
        status = verifyFactoryIdentityObservation(output, observation);
    }
    CryptoProvider::secureZero(&observation, sizeof(observation));
    if (status != FactoryIdentityStatus::Verified) {
        CryptoProvider::secureZero(&output, sizeof(output));
    }
    return status;
}

namespace {

bool controllerAuthorityViewExact(
    const ControllerAuthorityStateView &left,
    const ControllerAuthorityStateView &right
) {
    return left.paired == right.paired &&
        (!left.paired ||
         (left.controller_epoch == right.controller_epoch &&
          CryptoProvider::constantTimeEqual(
              left.board_id, right.board_id, sizeof(left.board_id)) &&
          left.active.key_id == right.active.key_id &&
          left.active.generation == right.active.generation &&
          CryptoProvider::constantTimeEqual(
              left.active.credential_id, right.active.credential_id,
              sizeof(left.active.credential_id)) &&
          CryptoProvider::constantTimeEqual(
              left.active.proof_key, right.active.proof_key,
              sizeof(left.active.proof_key))));
}

bool tlsDescriptorExact(
    const TlsIdentityDescriptor &left,
    const TlsIdentityDescriptor &right
) {
    return left.generation == right.generation &&
        left.not_before_epoch_ms == right.not_before_epoch_ms &&
        left.not_after_epoch_ms == right.not_after_epoch_ms &&
        CryptoProvider::constantTimeEqual(
            left.certificate_sha256, right.certificate_sha256, 32) &&
        CryptoProvider::constantTimeEqual(
            left.spki_sha256, right.spki_sha256, 32) &&
        CryptoProvider::constantTimeEqual(
            left.private_key_sha256, right.private_key_sha256, 32);
}

} // namespace

EspPersistentControllerAuthorityStateStore::
EspPersistentControllerAuthorityStateStore(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store
) : state_(state), atomic_store_(atomic_store), blob_store_(blob_store) {}

ControllerAuthorityStateStatus
EspPersistentControllerAuthorityStateStore::loadControllerAuthority(
    ControllerAuthorityStateView &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!state_.provisioning.board_identity_provisioned ||
        !bytesNonzero(state_.provisioning.board_id.bytes,
                      sizeof(state_.provisioning.board_id.bytes))) {
        return ControllerAuthorityStateStatus::InvalidState;
    }
    output.paired = state_.pairing.pairing_provisioned;
    memcpy(output.board_id, state_.provisioning.board_id.bytes,
           sizeof(output.board_id));
    if (!output.paired) return ControllerAuthorityStateStatus::Ok;
    if (state_.pairing.key_id == 0 || state_.pairing.epoch == 0 ||
        state_.pairing.credential_generation == 0 ||
        !bytesNonzero(state_.pairing.credential_id.bytes,
                      sizeof(state_.pairing.credential_id.bytes)) ||
        !bytesNonzero(state_.pairing.token_verifier,
                      sizeof(state_.pairing.token_verifier))) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return ControllerAuthorityStateStatus::InvalidState;
    }
    output.controller_epoch = state_.pairing.epoch;
    memcpy(output.active.credential_id, state_.pairing.credential_id.bytes,
           sizeof(output.active.credential_id));
    output.active.key_id = state_.pairing.key_id;
    output.active.generation = state_.pairing.credential_generation;
    memcpy(output.active.proof_key, state_.pairing.token_verifier,
           sizeof(output.active.proof_key));
    return ControllerAuthorityStateStatus::Ok;
}

EspPersistentTlsIdentityStateStore::EspPersistentTlsIdentityStateStore(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store
) : state_(state), atomic_store_(atomic_store), blob_store_(blob_store) {}

TlsIdentityActiveStateStatus
EspPersistentTlsIdentityStateStore::loadActiveTlsIdentity(
    TlsIdentityDescriptor &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!state_.provisioning.tls_identity_provisioned ||
        !platformDescribeTlsIdentity(
            state_.provisioning.board_id.bytes,
            state_.provisioning.tls_certificate_der,
            state_.provisioning.tls_certificate_length,
            state_.provisioning.tls_private_key_der,
            state_.provisioning.tls_private_key_length,
            1, output)) {
        return TlsIdentityActiveStateStatus::InvalidState;
    }
    // Schema-v4 predates TLS generation. The rotation journal supplies the
    // only generation authority; zero means "compare credential material".
    output.generation = 0;
    return TlsIdentityActiveStateStatus::Ok;
}

TlsIdentityActiveStateStatus
EspPersistentTlsIdentityStateStore::commitActiveTlsIdentity(
    const TlsIdentityDescriptor &expected,
    const TlsIdentityCredential &candidate
) {
    TlsIdentityDescriptor current = {};
    TlsIdentityDescriptor verified_candidate = {};
    const bool valid = platformDescribeTlsIdentity(
            state_.provisioning.board_id.bytes,
            state_.provisioning.tls_certificate_der,
            state_.provisioning.tls_certificate_length,
            state_.provisioning.tls_private_key_der,
            state_.provisioning.tls_private_key_length,
            expected.generation, current) &&
        platformDescribeTlsIdentity(
            state_.provisioning.board_id.bytes,
            candidate.certificate_der, candidate.certificate_length,
            candidate.private_key_der, candidate.private_key_length,
            candidate.descriptor.generation, verified_candidate) &&
        tlsDescriptorExact(current, expected) &&
        tlsDescriptorExact(verified_candidate, candidate.descriptor);
    CryptoProvider::secureZero(&current, sizeof(current));
    CryptoProvider::secureZero(
        &verified_candidate, sizeof(verified_candidate));
    if (!valid) return TlsIdentityActiveStateStatus::InvalidState;

    state_.provisioning.tls_certificate_length = candidate.certificate_length;
    state_.provisioning.tls_private_key_length = candidate.private_key_length;
    CryptoProvider::secureZero(
        state_.provisioning.tls_certificate_der,
        sizeof(state_.provisioning.tls_certificate_der));
    CryptoProvider::secureZero(
        state_.provisioning.tls_private_key_der,
        sizeof(state_.provisioning.tls_private_key_der));
    memcpy(state_.provisioning.tls_certificate_der,
           candidate.certificate_der, candidate.certificate_length);
    memcpy(state_.provisioning.tls_private_key_der,
           candidate.private_key_der, candidate.private_key_length);
    state_.board_revision += 1U;
    if (atomic_store_.commit(blob_store_, state_) != StateCodecStatus::Ok) {
        if (atomic_store_.load(blob_store_, state_) != StateCodecStatus::Ok) {
            clearPersistentState(state_);
        }
        return TlsIdentityActiveStateStatus::StorageFailure;
    }
    TlsIdentityDescriptor readback = {};
    const bool exact = platformDescribeTlsIdentity(
            state_.provisioning.board_id.bytes,
            state_.provisioning.tls_certificate_der,
            state_.provisioning.tls_certificate_length,
            state_.provisioning.tls_private_key_der,
            state_.provisioning.tls_private_key_length,
            candidate.descriptor.generation, readback) &&
        tlsDescriptorExact(readback, candidate.descriptor);
    CryptoProvider::secureZero(&readback, sizeof(readback));
    return exact ? TlsIdentityActiveStateStatus::Ok
                 : TlsIdentityActiveStateStatus::StorageFailure;
}

EspTlsIdentityMaterialVerifier::EspTlsIdentityMaterialVerifier(
    const uint8_t board_id[16]
) : board_id_{} {
    if (board_id != nullptr) memcpy(board_id_, board_id, sizeof(board_id_));
}

bool EspTlsIdentityMaterialVerifier::verifyTlsIdentityMaterial(
    const TlsIdentityCredential &credential
) {
    TlsIdentityDescriptor described = {};
    const bool valid = platformDescribeTlsIdentity(
            board_id_, credential.certificate_der,
            credential.certificate_length,
            credential.private_key_der,
            credential.private_key_length,
            credential.descriptor.generation, described) &&
        tlsDescriptorExact(described, credential.descriptor);
    CryptoProvider::secureZero(&described, sizeof(described));
    return valid;
}

ControllerAuthorityStateStatus
EspPersistentControllerAuthorityStateStore::commitControllerAuthority(
    const ControllerAuthorityStateView &expected,
    const ControllerAuthorityStateView &candidate
) {
    ControllerAuthorityStateView current = {};
    if (loadControllerAuthority(current) != ControllerAuthorityStateStatus::Ok) {
        return ControllerAuthorityStateStatus::StorageFailure;
    }
    const bool current_exact = controllerAuthorityViewExact(current, expected);
    CryptoProvider::secureZero(&current, sizeof(current));
    if (!current_exact) return ControllerAuthorityStateStatus::Conflict;
    if (!expected.paired || !candidate.paired ||
        candidate.controller_epoch != expected.controller_epoch ||
        !CryptoProvider::constantTimeEqual(
            candidate.board_id, expected.board_id, sizeof(candidate.board_id)) ||
        expected.active.generation == UINT64_MAX ||
        candidate.active.generation != expected.active.generation + 1U ||
        candidate.active.key_id <= expected.active.key_id ||
        candidate.active.key_id == 0 ||
        !bytesNonzero(candidate.active.credential_id,
                      sizeof(candidate.active.credential_id)) ||
        !bytesNonzero(candidate.active.proof_key,
                      sizeof(candidate.active.proof_key)) ||
        state_.board_revision == UINT64_MAX) {
        return ControllerAuthorityStateStatus::InvalidState;
    }

    memcpy(state_.pairing.credential_id.bytes,
           candidate.active.credential_id,
           sizeof(state_.pairing.credential_id.bytes));
    state_.pairing.key_id = candidate.active.key_id;
    state_.pairing.epoch = candidate.controller_epoch;
    state_.pairing.credential_generation = candidate.active.generation;
    memcpy(state_.pairing.token_verifier, candidate.active.proof_key,
           sizeof(state_.pairing.token_verifier));
    state_.pairing.next_receive_sequence = 1;
    state_.pairing.next_transmit_sequence = 1;
    memset(state_.lan_results, 0, sizeof(state_.lan_results));
    state_.board_revision += 1U;
    if (atomic_store_.commit(blob_store_, state_) != StateCodecStatus::Ok) {
        if (atomic_store_.load(blob_store_, state_) != StateCodecStatus::Ok) {
            clearPersistentState(state_);
        }
        return ControllerAuthorityStateStatus::StorageFailure;
    }
    ControllerAuthorityStateView readback = {};
    const bool exact_readback =
        loadControllerAuthority(readback) == ControllerAuthorityStateStatus::Ok &&
        controllerAuthorityViewExact(readback, candidate);
    CryptoProvider::secureZero(&readback, sizeof(readback));
    return exact_readback ? ControllerAuthorityStateStatus::Ok
                          : ControllerAuthorityStateStatus::StorageFailure;
}

EspProtectedNvsStore::EspProtectedNvsStore()
    : status_{}, state_handle_(0), ota_handle_(0), state5_handle_(0),
      partition_initialized_(false) {}

EspProtectedNvsStore::~EspProtectedNvsStore() {
    closeHandle(state_handle_);
    closeHandle(ota_handle_);
    closeHandle(state5_handle_);
    if (partition_initialized_) {
        (void)nvs_flash_deinit_partition(kProtectedPartitionLabel);
        partition_initialized_ = false;
    }
}

HardwareSecurityStatus EspProtectedNvsStore::begin() {
    closeHandle(state_handle_);
    closeHandle(ota_handle_);
    closeHandle(state5_handle_);
    if (partition_initialized_) {
        (void)nvs_flash_deinit_partition(kProtectedPartitionLabel);
        partition_initialized_ = false;
    }
    memset(&status_, 0, sizeof(status_));
    status_.flash_encryption_enabled = esp_flash_encryption_enabled();
    status_.flash_encryption_release_mode =
        esp_get_flash_encryption_mode() == ESP_FLASH_ENC_MODE_RELEASE;
    status_.secure_boot_enabled = esp_secure_boot_enabled();
#if defined(RANGELINK_INTEGRATION)
    // The reversible integration image intentionally runs with these release
    // protections disabled. Do not call the verbose production validators:
    // on an unlocked lab board they emit alarming error text even though the
    // integration policy has already made the test-only state explicit.
    status_.flash_encryption_release_configuration_valid = false;
    status_.secure_boot_release_configuration_valid = false;
#else
    status_.flash_encryption_release_configuration_valid =
        esp_flash_encryption_cfg_verify_release_mode();
    status_.secure_boot_release_configuration_valid =
        esp_secure_boot_cfg_verify_release_mode();
#endif
    status_.uart_rom_download_disabled =
        esp_efuse_read_field_bit(ESP_EFUSE_UART_DOWNLOAD_DIS);
    status_.jtag_disabled =
        esp_efuse_read_field_bit(ESP_EFUSE_JTAG_DISABLE);
    status_.download_decrypt_disabled =
        esp_efuse_read_field_bit(ESP_EFUSE_DISABLE_DL_DECRYPT);
    status_.download_encrypt_disabled =
        esp_efuse_read_field_bit(ESP_EFUSE_DISABLE_DL_ENCRYPT);
    status_.download_cache_disabled =
        esp_efuse_read_field_bit(ESP_EFUSE_DISABLE_DL_CACHE);

    const esp_partition_t *keys = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS_KEYS,
        kNvsKeysPartitionLabel
    );
    const esp_partition_t *state_partition = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS,
        kProtectedPartitionLabel
    );
    status_.nvs_keys_partition_present = keys != nullptr;
    status_.protected_state_partition_present = state_partition != nullptr;
    if (state_partition == nullptr) return status_;

#if defined(RANGELINK_INTEGRATION)
    // Integration images use a disposable plaintext NVS image on an unlocked
    // lab board. This branch is compile-time unreachable from every production
    // role and exists only so the real BLE/UWB/LAN state machines can be tested
    // without consuming irreversible eFuses.
    const esp_err_t init_result = nvs_flash_init_partition(
        kProtectedPartitionLabel);
    if (init_result != ESP_OK) return status_;
    partition_initialized_ = true;
#else
    if (!status_.flash_encryption_enabled ||
        !status_.flash_encryption_release_mode ||
        !status_.secure_boot_enabled ||
        !status_.irreversibleDebugLockdownComplete() ||
        keys == nullptr) return status_;

#if !defined(CONFIG_NVS_ENCRYPTION) || !CONFIG_NVS_ENCRYPTION
    // The stock diagnostic-oriented Arduino SDK omits encrypted-NVS symbols.
    // A production factory build must enable CONFIG_NVS_ENCRYPTION; never
    // silently fall back to plaintext NVS.
    return status_;
#else
    nvs_sec_cfg_t security_configuration = {};
    const esp_err_t keys_result = nvs_flash_read_security_cfg(keys, &security_configuration);
    status_.nvs_keys_loaded = keys_result == ESP_OK;
    if (!status_.nvs_keys_loaded) {
        CryptoProvider::secureZero(&security_configuration,
                                   sizeof(security_configuration));
        return status_;
    }
    const esp_err_t init_result = nvs_flash_secure_init_partition(
        kProtectedPartitionLabel, &security_configuration
    );
    CryptoProvider::secureZero(&security_configuration, sizeof(security_configuration));
    if (init_result != ESP_OK) return status_;
    partition_initialized_ = true;
#endif
#endif

    nvs_handle_t state_opened = 0;
    nvs_handle_t ota_opened = 0;
    nvs_handle_t state5_opened = 0;
    const esp_err_t state_result = nvs_open_from_partition(
        kProtectedPartitionLabel, kStateNamespace, NVS_READWRITE, &state_opened);
    if (state_result == ESP_OK) status_.state_namespace_open = true;
    const esp_err_t ota_result = state_result == ESP_OK
        ? nvs_open_from_partition(kProtectedPartitionLabel, kOtaNamespace,
                                  NVS_READWRITE, &ota_opened)
        : ESP_FAIL;
    if (ota_result == ESP_OK) status_.ota_namespace_open = true;
    const esp_err_t state5_result = ota_result == ESP_OK
        ? nvs_open_from_partition(kProtectedPartitionLabel, kState5Namespace,
                                  NVS_READWRITE, &state5_opened)
        : ESP_FAIL;
    if (state5_result == ESP_OK) status_.state5_namespace_open = true;
    if (state_result != ESP_OK || ota_result != ESP_OK ||
        state5_result != ESP_OK) {
        if (state_opened != 0) nvs_close(state_opened);
        if (ota_opened != 0) nvs_close(ota_opened);
        if (state5_opened != 0) nvs_close(state5_opened);
        (void)nvs_flash_deinit_partition(kProtectedPartitionLabel);
        partition_initialized_ = false;
        status_.state_namespace_open = false;
        status_.ota_namespace_open = false;
        status_.state5_namespace_open = false;
        return status_;
    }
    state_handle_ = static_cast<uint32_t>(state_opened);
    ota_handle_ = static_cast<uint32_t>(ota_opened);
    state5_handle_ = static_cast<uint32_t>(state5_opened);
    status_.protected_state_initialized = true;
    return status_;
}

bool EspProtectedNvsStore::ready() const {
    return state_handle_ != 0 && ota_handle_ != 0 && state5_handle_ != 0 &&
        partition_initialized_ && status_.productionAuthorizationAllowed();
}

const HardwareSecurityStatus &EspProtectedNvsStore::status() const { return status_; }

bool EspProtectedNvsStore::readSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1) return false;
    bool not_found = false;
    bool resource_limit = false;
    return readBlob(state_handle_, kStateSlotNames[slot], output, capacity,
                    length, not_found, resource_limit);
}

bool EspProtectedNvsStore::writeSlot(uint8_t slot, const uint8_t *input, size_t length) {
    if (!ready() || slot > 1 || input == nullptr || length == 0 ||
        length > kPersistentImageMaximumBytes) return false;
    return writeBlob(state_handle_, kStateSlotNames[slot], input, length);
}

OtaJournalStorageStatus EspProtectedNvsStore::readJournalSlot(
    OtaJournalStorageSlot slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    const uint8_t index = static_cast<uint8_t>(slot);
    if (!ready() || index > 1 || output == nullptr) {
        length = 0;
        return OtaJournalStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(ota_handle_, kOtaSlotNames[index], output, capacity, length,
                  not_found, resource_limit)) {
        return resource_limit ? OtaJournalStorageStatus::ResourceLimit
                              : OtaJournalStorageStatus::IoFailure;
    }
    return not_found ? OtaJournalStorageStatus::NotFound
                     : OtaJournalStorageStatus::Ok;
}

OtaJournalStorageStatus EspProtectedNvsStore::writeJournalSlot(
    OtaJournalStorageSlot slot,
    const uint8_t *input,
    size_t length
) {
    const uint8_t index = static_cast<uint8_t>(slot);
    if (!ready() || index > 1 || input == nullptr) {
        return OtaJournalStorageStatus::IoFailure;
    }
    // The atomic journal may repair either a schema-1 legacy peer or the
    // current schema-2 peer.  Keep this adapter typed to those two exact
    // wire sizes; accepting arbitrary blob lengths would turn the protected
    // namespace into an untyped write primitive, while rejecting 256-byte
    // records makes a valid legacy+corrupt-peer journal unrecoverable.
    if (length != kOtaJournalLegacyEncodedBytes &&
        length != kOtaJournalEncodedBytes) {
        return OtaJournalStorageStatus::ResourceLimit;
    }
    return writeBlob(ota_handle_, kOtaSlotNames[index], input, length)
        ? OtaJournalStorageStatus::Ok : OtaJournalStorageStatus::IoFailure;
}

bool EspProtectedNvsStore::readCapsuleSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (!ready() || slot > 1) return false;
    bool not_found = false;
    bool resource_limit = false;
    return readBlob(state5_handle_, kCapsuleSlotNames[slot], output, capacity,
                    length, not_found, resource_limit);
}

bool EspProtectedNvsStore::writeCapsuleSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    return ready() && slot <= 1 && length <= kV5CapsuleMaximumBytes &&
        writeBlob(state5_handle_, kCapsuleSlotNames[slot], input, length);
}

bool EspProtectedNvsStore::readAuthoritySlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (!ready() || slot > 1) return false;
    bool not_found = false;
    bool resource_limit = false;
    return readBlob(state5_handle_, kAuthoritySlotNames[slot], output,
                    capacity, length, not_found, resource_limit);
}

bool EspProtectedNvsStore::writeAuthoritySlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    return ready() && slot <= 1 && length == kMigrationAuthorityRecordBytes &&
        writeBlob(state5_handle_, kAuthoritySlotNames[slot], input, length);
}

bool EspProtectedNvsStore::readCommitSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (!ready() || slot > 1) return false;
    bool not_found = false;
    bool resource_limit = false;
    return readBlob(state5_handle_, kAuthorityCommitSlotNames[slot], output,
                    capacity, length, not_found, resource_limit);
}

bool EspProtectedNvsStore::writeCommitSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    return ready() && slot <= 1 &&
        length == kMigrationAuthorityCommitRecordBytes &&
        writeBlob(state5_handle_, kAuthorityCommitSlotNames[slot],
                  input, length);
}

bool EspProtectedNvsStore::readLifecycleSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (!ready() || slot > 1) return false;
    bool not_found = false;
    bool resource_limit = false;
    // The one-way lifecycle latch deliberately lives with the protected v4
    // root, not in the replaceable v5 capsule/authority namespace. Erasing
    // `state5` after cutover therefore cannot recreate a pristine/Allowed
    // lifecycle view.
    return readBlob(state_handle_, kLifecycleSlotNames[slot], output,
                    capacity, length, not_found, resource_limit);
}

bool EspProtectedNvsStore::writeLifecycleSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    return ready() && slot <= 1 &&
        length == kMigrationLifecycleRecordBytes &&
        writeBlob(state_handle_, kLifecycleSlotNames[slot], input, length);
}

bool EspProtectedNvsStore::readLegacyBridgeSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (!ready() || slot > 1) return false;
    bool not_found = false;
    bool resource_limit = false;
    return readBlob(state5_handle_, kLegacyBridgeSlotNames[slot], output,
                    capacity, length, not_found, resource_limit);
}

bool EspProtectedNvsStore::writeLegacyBridgeSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    return ready() && slot <= 1 && input != nullptr &&
        length == kLegacyOtaBridgeStoreRecordBytes &&
        writeBlob(state5_handle_, kLegacyBridgeSlotNames[slot], input, length);
}

bool EspProtectedNvsStore::readOperationalIntentSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (!ready() || slot > 1) {
        length = 0;
        return false;
    }
    bool not_found = false;
    bool resource_limit = false;
    return readBlob(state5_handle_, kOperationalIntentSlotNames[slot],
                    output, capacity, length, not_found, resource_limit);
}

bool EspProtectedNvsStore::writeOperationalIntentSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    return ready() && slot <= 1 && input != nullptr &&
        length == kMigrationOperationalIntentEncodedBytes &&
        writeBlob(state5_handle_, kOperationalIntentSlotNames[slot],
                  input, length);
}

LanReceiptStorageStatus EspProtectedNvsStore::readLanReceiptSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1 || output == nullptr) {
        return LanReceiptStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(state5_handle_, kLanReceiptSlotNames[slot], output,
                  capacity, length, not_found, resource_limit)) {
        return resource_limit ? LanReceiptStorageStatus::ResourceLimit
                              : LanReceiptStorageStatus::IoFailure;
    }
    return not_found ? LanReceiptStorageStatus::NotFound
                     : LanReceiptStorageStatus::Ok;
}

LanReceiptStorageStatus EspProtectedNvsStore::writeLanReceiptSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1 || input == nullptr ||
        length != kLanReceiptJournalEncodedBytes) {
        return LanReceiptStorageStatus::IoFailure;
    }
    return writeBlob(state5_handle_, kLanReceiptSlotNames[slot], input, length)
        ? LanReceiptStorageStatus::Ok : LanReceiptStorageStatus::IoFailure;
}

bool EspProtectedNvsStore::readFactoryIdentitySlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kFactoryIdentityBindingBytes) {
        return false;
    }
    bool not_found = false;
    bool resource_limit = false;
    return readBlob(
        state5_handle_, kFactoryIdentitySlotNames[slot], output, capacity,
        length, not_found, resource_limit
    ) && !not_found && !resource_limit;
}

ControllerRotationStorageStatus EspProtectedNvsStore::readControllerRotationSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kControllerRotationRecordBytes) {
        return ControllerRotationStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(
            state5_handle_, kControllerRotationSlotNames[slot], output,
            capacity, length, not_found, resource_limit)) {
        return ControllerRotationStorageStatus::IoFailure;
    }
    return not_found ? ControllerRotationStorageStatus::Empty
                     : ControllerRotationStorageStatus::Ok;
}

ControllerRotationStorageStatus EspProtectedNvsStore::writeControllerRotationSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1 || input == nullptr ||
        length != kControllerRotationRecordBytes) {
        return ControllerRotationStorageStatus::IoFailure;
    }
    return writeBlob(
        state5_handle_, kControllerRotationSlotNames[slot], input, length
    ) ? ControllerRotationStorageStatus::Ok
      : ControllerRotationStorageStatus::IoFailure;
}

OwnerRecoveryStorageStatus EspProtectedNvsStore::readOwnerRecoverySlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kOwnerRecoveryRecordBytes) {
        return OwnerRecoveryStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(
            state5_handle_, kOwnerRecoverySlotNames[slot], output,
            capacity, length, not_found, resource_limit)) {
        return OwnerRecoveryStorageStatus::IoFailure;
    }
    return not_found ? OwnerRecoveryStorageStatus::Empty
                     : OwnerRecoveryStorageStatus::Ok;
}

OwnerRecoveryStorageStatus EspProtectedNvsStore::writeOwnerRecoverySlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1 || input == nullptr ||
        length != kOwnerRecoveryRecordBytes) {
        return OwnerRecoveryStorageStatus::IoFailure;
    }
    return writeBlob(
        state5_handle_, kOwnerRecoverySlotNames[slot], input, length)
        ? OwnerRecoveryStorageStatus::Ok
        : OwnerRecoveryStorageStatus::IoFailure;
}

TlsIdentityRotationStorageStatus
EspProtectedNvsStore::readTlsIdentityRotationSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kTlsIdentityRotationRecordBytes) {
        return TlsIdentityRotationStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(
            state5_handle_, kTlsIdentityRotationSlotNames[slot], output,
            capacity, length, not_found, resource_limit)) {
        return TlsIdentityRotationStorageStatus::IoFailure;
    }
    return not_found ? TlsIdentityRotationStorageStatus::Empty
                     : TlsIdentityRotationStorageStatus::Ok;
}

TlsIdentityRotationStorageStatus
EspProtectedNvsStore::writeTlsIdentityRotationSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1 || input == nullptr ||
        length != kTlsIdentityRotationRecordBytes) {
        return TlsIdentityRotationStorageStatus::IoFailure;
    }
    return writeBlob(
        state5_handle_, kTlsIdentityRotationSlotNames[slot], input, length)
        ? TlsIdentityRotationStorageStatus::Ok
        : TlsIdentityRotationStorageStatus::IoFailure;
}

TlsIdentityCredentialStatus
EspProtectedNvsStore::readTlsIdentityCredentialSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kTlsIdentityCredentialRecordBytes) {
        return TlsIdentityCredentialStatus::StorageFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(
            state5_handle_, kTlsIdentityCredentialSlotNames[slot], output,
            capacity, length, not_found, resource_limit)) {
        return TlsIdentityCredentialStatus::StorageFailure;
    }
    return not_found ? TlsIdentityCredentialStatus::Empty
                     : TlsIdentityCredentialStatus::Ok;
}

TlsIdentityCredentialStatus
EspProtectedNvsStore::writeTlsIdentityCredentialSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1 || input == nullptr ||
        length != kTlsIdentityCredentialRecordBytes) {
        return TlsIdentityCredentialStatus::StorageFailure;
    }
    return writeBlob(
        state5_handle_, kTlsIdentityCredentialSlotNames[slot], input, length)
        ? TlsIdentityCredentialStatus::Ok
        : TlsIdentityCredentialStatus::StorageFailure;
}

TlsIdentityCredentialStatus
EspProtectedNvsStore::eraseTlsIdentityCredentialSlot(uint8_t slot) {
    if (!ready() || slot > 1) {
        return TlsIdentityCredentialStatus::StorageFailure;
    }
    const nvs_handle_t handle = static_cast<nvs_handle_t>(state5_handle_);
    const esp_err_t erased = nvs_erase_key(
        handle, kTlsIdentityCredentialSlotNames[slot]);
    if (erased != ESP_OK && erased != ESP_ERR_NVS_NOT_FOUND) {
        return TlsIdentityCredentialStatus::StorageFailure;
    }
    return nvs_commit(handle) == ESP_OK
        ? TlsIdentityCredentialStatus::Ok
        : TlsIdentityCredentialStatus::StorageFailure;
}

WifiCredentialStorageStatus
EspProtectedNvsStore::readWifiCredentialJournalSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kWifiCredentialJournalEncodedBytes) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(
            state5_handle_, kWifiCredentialJournalSlotNames[slot], output,
            capacity, length, not_found, resource_limit)) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    return not_found ? WifiCredentialStorageStatus::Empty
                     : WifiCredentialStorageStatus::Ok;
}

WifiCredentialStorageStatus
EspProtectedNvsStore::writeWifiCredentialJournalSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1 || input == nullptr ||
        length != kWifiCredentialJournalEncodedBytes) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    return writeBlob(
        state5_handle_, kWifiCredentialJournalSlotNames[slot], input, length)
        ? WifiCredentialStorageStatus::Ok
        : WifiCredentialStorageStatus::IoFailure;
}

WifiCredentialStorageStatus
EspProtectedNvsStore::eraseWifiCredentialJournalSlot(uint8_t slot) {
    if (!ready() || slot > 1) return WifiCredentialStorageStatus::IoFailure;
    const nvs_handle_t handle = static_cast<nvs_handle_t>(state5_handle_);
    const esp_err_t erased = nvs_erase_key(
        handle, kWifiCredentialJournalSlotNames[slot]);
    if (erased != ESP_OK && erased != ESP_ERR_NVS_NOT_FOUND) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    return nvs_commit(handle) == ESP_OK
        ? WifiCredentialStorageStatus::Ok
        : WifiCredentialStorageStatus::IoFailure;
}

WifiCredentialStorageStatus EspProtectedNvsStore::readWifiCredentialSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kWifiCredentialEncodedBytes) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(
            state5_handle_, kWifiCredentialSlotNames[slot], output, capacity,
            length, not_found, resource_limit)) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    return not_found ? WifiCredentialStorageStatus::Empty
                     : WifiCredentialStorageStatus::Ok;
}

WifiCredentialStorageStatus EspProtectedNvsStore::writeWifiCredentialSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1 || input == nullptr ||
        length != kWifiCredentialEncodedBytes) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    return writeBlob(
        state5_handle_, kWifiCredentialSlotNames[slot], input, length)
        ? WifiCredentialStorageStatus::Ok
        : WifiCredentialStorageStatus::IoFailure;
}

WifiCredentialStorageStatus
EspProtectedNvsStore::eraseWifiCredentialSlot(uint8_t slot) {
    if (!ready() || slot > 1) return WifiCredentialStorageStatus::IoFailure;
    const nvs_handle_t handle = static_cast<nvs_handle_t>(state5_handle_);
    const esp_err_t erased = nvs_erase_key(
        handle, kWifiCredentialSlotNames[slot]);
    if (erased != ESP_OK && erased != ESP_ERR_NVS_NOT_FOUND) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    return nvs_commit(handle) == ESP_OK
        ? WifiCredentialStorageStatus::Ok
        : WifiCredentialStorageStatus::IoFailure;
}

WifiCredentialStorageStatus EspProtectedNvsStore::readWifiSetupSecret(
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || output == nullptr ||
        capacity < kWifiSetupSecretMaximumBytes) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(
            state5_handle_, kWifiSetupSecretName, output, capacity, length,
            not_found, resource_limit)) {
        return WifiCredentialStorageStatus::IoFailure;
    }
    if (not_found || length < kWifiSetupSecretMinimumBytes ||
        length > kWifiSetupSecretMaximumBytes) {
        CryptoProvider::secureZero(output, capacity);
        length = 0;
        return not_found ? WifiCredentialStorageStatus::Empty
                         : WifiCredentialStorageStatus::InvalidRecord;
    }
    return WifiCredentialStorageStatus::Ok;
}

bool EspProtectedNvsStore::readWifiPowerSettings(
    uint8_t output[kWifiPowerSettingsBytes], bool &present) {
    present = false;
    if (!ready() || output == nullptr) return false;
    size_t length = 0;
    bool absent = false, limited = false;
    if (!readBlob(state_handle_, "wifi_power", output, kWifiPowerSettingsBytes,
                  length, absent, limited)) return false;
    present = !absent;
    return absent || length == kWifiPowerSettingsBytes;
}

bool EspProtectedNvsStore::writeWifiPowerSettings(
    const uint8_t input[kWifiPowerSettingsBytes]) {
    return ready() && input != nullptr &&
        writeBlob(state_handle_, "wifi_power", input, kWifiPowerSettingsBytes);
}

RegistrationAccessStorageStatus EspProtectedNvsStore::readRegistrationAccess(
    uint8_t slot, uint8_t *output, size_t capacity, size_t &length
) {
    length = 0;
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kRegistrationAccessRecordBytes) return RegistrationAccessStorageStatus::Error;
    bool absent = false;
    bool limited = false;
    if (!readBlob(state5_handle_, slot == 0 ? "reg_access0" : "reg_access1",
            output, capacity, length, absent, limited)) return RegistrationAccessStorageStatus::Error;
    return absent ? RegistrationAccessStorageStatus::Empty : RegistrationAccessStorageStatus::Ok;
}

bool EspProtectedNvsStore::writeRegistrationAccess(
    uint8_t slot, const uint8_t *input, size_t length
) {
    return ready() && slot <= 1 && input != nullptr &&
        length == kRegistrationAccessRecordBytes &&
        writeBlob(state5_handle_, slot == 0 ? "reg_access0" : "reg_access1", input, length);
}

TrustedTimeAnchorStorageStatus
EspProtectedNvsStore::readTrustedTimeAnchorSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1 || output == nullptr ||
        capacity < kTrustedTimeAnchorRecordBytes) {
        return TrustedTimeAnchorStorageStatus::IoFailure;
    }
    bool not_found = false;
    bool resource_limit = false;
    if (!readBlob(
            state5_handle_, kTrustedTimeAnchorSlotNames[slot], output,
            capacity, length, not_found, resource_limit)) {
        return TrustedTimeAnchorStorageStatus::IoFailure;
    }
    return not_found ? TrustedTimeAnchorStorageStatus::Empty
                     : TrustedTimeAnchorStorageStatus::Ok;
}

TrustedTimeAnchorStorageStatus
EspProtectedNvsStore::writeTrustedTimeAnchorSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1 || input == nullptr ||
        length != kTrustedTimeAnchorRecordBytes) {
        return TrustedTimeAnchorStorageStatus::IoFailure;
    }
    return writeBlob(
        state5_handle_, kTrustedTimeAnchorSlotNames[slot], input, length)
        ? TrustedTimeAnchorStorageStatus::Ok
        : TrustedTimeAnchorStorageStatus::IoFailure;
}

} // namespace production
} // namespace rangelink
#endif
