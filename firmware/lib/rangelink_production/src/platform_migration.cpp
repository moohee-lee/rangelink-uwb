#include "rangelink_production/platform_migration.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <new>
#include <string.h>
#include <utility>

#include <esp_flash.h>
#include <esp_heap_caps.h>
#include <esp_mac.h>
#include <esp_memory_utils.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/ota_image_descriptor.h"
#include "rangelink_production/platform_ble.h"
#include "rangelink_production/platform_lan.h"
#include "rangelink_production/platform_ota.h"
#include "rangelink_production/platform_rescue_ota.h"
#include "rangelink_production/platform_rescue_transport.h"
#include "rangelink_production/platform_security.h"
#include "rangelink_production/platform_uwb.h"
#include "rangelink_production/platform_wifi.h"
#include "rangelink_production/product_trust_anchor.h"
#include "rangelink_production/rescue_discovery_scope.h"
#include "rangelink_production/role2_rescue_working_set.h"
#include "rangelink_production/ota_reconciliation.h"

namespace rangelink {
namespace production {

namespace {

bool phaseHasParkedRescue(MigrationPhase phase) {
    return static_cast<uint8_t>(phase) >=
        static_cast<uint8_t>(MigrationPhase::RescueVerified);
}

struct ScopedWorkspaceWipe {
    uint8_t *bytes;
    size_t length;

    void release() {
        bytes = nullptr;
        length = 0;
    }

    ~ScopedWorkspaceWipe() {
        if (bytes != nullptr && length != 0U) {
            CryptoProvider::secureZero(bytes, length);
        }
    }
};

struct ScopedLifecycleBinding {
    AtomicMigrationLifecycleLatch *latch;

    ~ScopedLifecycleBinding() {
        if (latch != nullptr) latch->clearTransientBindings();
    }
};

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr || length == 0) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

bool exporterBindingEqual(
    const RescueTransportExporterBinding &left,
    const RescueTransportExporterBinding &right
) {
    return left.authority_serial == right.authority_serial &&
        left.board_epoch == right.board_epoch &&
        left.boot_session_nonce == right.boot_session_nonce &&
        left.credential_epoch == right.credential_epoch &&
        left.credential_generation == right.credential_generation &&
        left.credential_key_id == right.credential_key_id &&
        left.maintenance_intent_generation ==
            right.maintenance_intent_generation &&
        CryptoProvider::constantTimeEqual(
            left.board_id, right.board_id, sizeof(left.board_id)) &&
        CryptoProvider::constantTimeEqual(
            left.controller_credential_id,
            right.controller_credential_id,
            sizeof(left.controller_credential_id)) &&
        CryptoProvider::constantTimeEqual(
            left.discovery_scope_hash, right.discovery_scope_hash,
            sizeof(left.discovery_scope_hash)) &&
        CryptoProvider::constantTimeEqual(
            left.product_ca_spki_digest, right.product_ca_spki_digest,
            sizeof(left.product_ca_spki_digest)) &&
        CryptoProvider::constantTimeEqual(
            left.tls_uri_san_digest, right.tls_uri_san_digest,
            sizeof(left.tls_uri_san_digest));
}

bool buildProductionHardwareIdentity(
    const HardwareSecurityStatus &hardware,
    const OtaBootObservation &boot_observation,
    const MigrationAuthorityRecord &expected,
    uint8_t output[kV5DigestBytes]
) {
    CryptoProvider::secureZero(output, kV5DigestBytes);
    // The eFuse API fills all bytes on success. Failure never reads the buffer
    // and the common failure path scrubs it before returning.
    uint8_t base_mac[6];
    uint32_t flash_size = 0;
    if (esp_efuse_mac_get_default(base_mac) != ESP_OK ||
        esp_flash_get_size(nullptr, &flash_size) != ESP_OK ||
        flash_size == 0) {
        CryptoProvider::secureZero(base_mac, sizeof(base_mac));
        return false;
    }
    uint32_t flags = 0;
    if (hardware.secure_boot_enabled) {
        flags |= kMigrationHardwareSecureBootEnabled;
    }
    if (hardware.flash_encryption_enabled) {
        flags |= kMigrationHardwareFlashEncryptionEnabled;
    }
    if (hardware.uart_rom_download_disabled) {
        flags |= kMigrationHardwareUartDownloadDisabled;
    }
    if (hardware.jtag_disabled) {
        flags |= kMigrationHardwareJtagDisabled;
    }
    if (hardware.download_encrypt_disabled) {
        flags |= kMigrationHardwareDlEncryptDisabled;
    }
    if (hardware.download_decrypt_disabled) {
        flags |= kMigrationHardwareDlDecryptDisabled;
    }
    if (hardware.download_cache_disabled) {
        flags |= kMigrationHardwareDlCacheDisabled;
    }
    if (flags != kMigrationRequiredHardwareHardeningFlags) {
        CryptoProvider::secureZero(base_mac, sizeof(base_mac));
        return false;
    }
    uint8_t scalars[40] = {};
    writeBe32(scalars, flash_size);
    writeBe32(scalars + 4, flags);
    writeBe32(scalars + 8, boot_observation.hardware_secure_floor);
    writeBe64(scalars + 12,
              boot_observation.current_boot_session_nonce);
    writeBe64(scalars + 20, expected.board_epoch);
    writeBe32(scalars + 28, expected.rescue.partition_address);
    writeBe32(scalars + 32, expected.rescue.partition_size);
    scalars[36] = expected.rescue.partition_type;
    scalars[37] = expected.rescue.partition_subtype;
    constexpr uint8_t domain[] =
        "RangeLink-v2/hardware-identity-v1\0";
    const ByteSpan spans[] = {
        {domain, sizeof(domain) - 1U},
        {base_mac, sizeof(base_mac)},
        {expected.board_id, sizeof(expected.board_id)},
        {scalars, sizeof(scalars)},
    };
    const CryptoStatus status = CryptoProvider::sha256(
        spans, sizeof(spans) / sizeof(spans[0]), output);
    CryptoProvider::secureZero(base_mac, sizeof(base_mac));
    CryptoProvider::secureZero(scalars, sizeof(scalars));
    if (status != CryptoStatus::Ok) {
        CryptoProvider::secureZero(output, kV5DigestBytes);
        return false;
    }
    return true;
}

} // namespace

class ProductionRescueOtaPreTlsEvidenceVerifier final
    : public MigrationEvidenceVerifier {
public:
    ProductionRescueOtaPreTlsEvidenceVerifier()
        : ready_(false), expected_{}, freshness_{},
          boot_session_nonce_(0), observation_sequence_(0),
          hardware_observation_sequence_(0) {}

    ~ProductionRescueOtaPreTlsEvidenceVerifier() override { clear(); }

    bool begin(
        const MigrationAuthorityRecord &expected,
        const MigrationOperationalIntentRecord &intent,
        const PersistentState &state,
        const HardwareSecurityStatus &hardware,
        const OtaBootObservation &boot_observation,
        bool stored_sta_associated,
        uint32_t active_normal_services
    ) {
        clearObservation();
        if (!hardware.productionAuthorizationAllowed() ||
            boot_observation.status != OtaObservationStatus::Complete ||
            boot_observation.hardware_secure_floor_status !=
                OtaHardwareSecureFloorStatus::Complete ||
            boot_observation.current_boot_session_nonce == 0 ||
            expected.phase != MigrationPhase::CutoverArmed ||
            state.board_epoch == 0 ||
            state.board_epoch != expected.board_epoch ||
            state.board_epoch != intent.board_epoch ||
            memcmp(state.provisioning.board_id.bytes, expected.board_id,
                   sizeof(expected.board_id)) != 0 ||
            memcmp(intent.board_id, expected.board_id,
                   sizeof(expected.board_id)) != 0 ||
            intent.first_arm_authority_generation == 0 ||
            intent.first_arm_authority_generation >
                expected.record_generation ||
            boot_observation.hardware_secure_floor !=
                expected.secure_floor.observed_hardware_secure_floor ||
            expected.secure_floor.source_image_secure_version !=
                expected.secure_floor.observed_hardware_secure_floor ||
            !state.provisioning.wifi_provisioned ||
            state.provisioning.wifi_ssid_length == 0 ||
            state.provisioning.wifi_psk_length == 0 ||
            !stored_sta_associated || active_normal_services != 0 ||
            !state.pairing.pairing_provisioned ||
            state.pairing.epoch == 0 ||
            state.pairing.credential_generation == 0 ||
            state.pairing.key_id == 0) {
            return false;
        }
        uint8_t credential_nonzero = 0;
        uint8_t token_nonzero = 0;
        for (size_t index = 0;
             index < sizeof(state.pairing.credential_id.bytes); ++index) {
            credential_nonzero = static_cast<uint8_t>(
                credential_nonzero | state.pairing.credential_id.bytes[index]);
        }
        for (size_t index = 0;
             index < sizeof(state.pairing.token_verifier); ++index) {
            token_nonzero = static_cast<uint8_t>(
                token_nonzero | state.pairing.token_verifier[index]);
        }
        if (credential_nonzero == 0 || token_nonzero == 0) return false;

        OtaPartitionIdentity expected_rescue_partition = {};
        expected_rescue_partition.slot =
            expected.rescue.partition_subtype ==
                    kMigrationOta0PartitionSubtype
                ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
        expected_rescue_partition.address =
            expected.rescue.partition_address;
        expected_rescue_partition.size = expected.rescue.partition_size;
        const bool booted_from_rescue = isCanonicalOtaPartition(
                expected_rescue_partition) &&
            otaPartitionIdentityEqual(
                boot_observation.running_partition,
                expected_rescue_partition) &&
            otaPartitionIdentityEqual(
                boot_observation.boot_partition,
                expected_rescue_partition) &&
            boot_observation.running_state == OtaPlatformImageState::Valid &&
            boot_observation.running_image.evidence_status ==
                OtaImageEvidenceStatus::Verified &&
            boot_observation.running_image.software_version ==
                expected.rescue.software_version &&
            boot_observation.running_image.secure_version ==
                expected.rescue.secure_version &&
            CryptoProvider::constantTimeEqual(
                boot_observation.running_image.image_digest,
                expected.rescue.image_sha256,
                sizeof(expected.rescue.image_sha256));
        if (!booted_from_rescue) return false;

        OtaImageDescriptor compiled = {};
        const uint8_t *const compiled_bytes =
            compiledOtaImageDescriptorBytes();
        const bool compiled_role2 = compiled_bytes != nullptr &&
            decodeOtaImageDescriptor(
                compiled_bytes, kOtaImageDescriptorBytes, compiled) ==
                OtaImageDescriptorStatus::Ok &&
            compiled.role == OtaImageRole::V5RescueMigrator &&
            compiled.reader_abi == expected.rescue.reader_abi &&
            compiled.software_version ==
                expected.rescue.software_version &&
            compiled.secure_version == expected.rescue.secure_version &&
            memcmp(compiled.product_id, kRangeLinkOtaProductId,
                   sizeof(compiled.product_id)) == 0;
        if (!compiled_role2) return false;

        ProductTrustAnchorView anchor = {};
        BoardTlsCertificateValidation certificate = {};
        const ProductTrustAnchorStatus anchor_status =
            loadCompiledProductTrustAnchor(anchor);
        const ProductTrustAnchorStatus certificate_status =
            anchor_status == ProductTrustAnchorStatus::Ok
                ? validateBoardTlsCertificate(
                      anchor,
                      state.provisioning.tls_certificate_der,
                      state.provisioning.tls_certificate_length,
                      expected.board_id, false, certificate)
                : anchor_status;
        if (certificate_status !=
                ProductTrustAnchorStatus::LocalIdentityOnly ||
            !certificate.localIdentityValid()) {
            CryptoProvider::secureZero(&anchor, sizeof(anchor));
            CryptoProvider::secureZero(&certificate, sizeof(certificate));
            return false;
        }

        uint8_t ota_key_digest[kV5DigestBytes] = {};
        const ByteSpan ota_key_span = {
            state.provisioning.ota_public_key,
            sizeof(state.provisioning.ota_public_key),
        };
        const CryptoStatus key_status = CryptoProvider::sha256(
            &ota_key_span, 1, ota_key_digest);
        const bool key_matches = key_status == CryptoStatus::Ok &&
            CryptoProvider::constantTimeEqual(
                ota_key_digest,
                intent.ota_public_key_sha256,
                sizeof(ota_key_digest));
        if (!key_matches) {
            CryptoProvider::secureZero(ota_key_digest,
                                       sizeof(ota_key_digest));
            CryptoProvider::secureZero(&anchor, sizeof(anchor));
            CryptoProvider::secureZero(&certificate, sizeof(certificate));
            return false;
        }

        if (observation_sequence_ == UINT64_MAX ||
            hardware_observation_sequence_ == UINT64_MAX) {
            CryptoProvider::secureZero(ota_key_digest,
                                       sizeof(ota_key_digest));
            CryptoProvider::secureZero(&anchor, sizeof(anchor));
            CryptoProvider::secureZero(&certificate, sizeof(certificate));
            return false;
        }
        if (boot_session_nonce_ != 0 &&
            boot_session_nonce_ !=
                boot_observation.current_boot_session_nonce) {
            observation_sequence_ = 0;
            hardware_observation_sequence_ = 0;
        }
        boot_session_nonce_ = boot_observation.current_boot_session_nonce;
        ++observation_sequence_;
        ++hardware_observation_sequence_;

        freshness_ = {};
        freshness_.boot_session_nonce = boot_session_nonce_;
        freshness_.observation_sequence = observation_sequence_;
        freshness_.credential_epoch = state.pairing.epoch;
        freshness_.credential_generation =
            state.pairing.credential_generation;
        freshness_.credential_key_id = state.pairing.key_id;
        memcpy(freshness_.controller_credential_id,
               state.pairing.credential_id.bytes,
               sizeof(freshness_.controller_credential_id));
        memcpy(freshness_.controller_token_verifier,
               state.pairing.token_verifier,
               sizeof(freshness_.controller_token_verifier));
        freshness_.hardware_observation_sequence =
            hardware_observation_sequence_;
        freshness_.board_epoch = state.board_epoch;
        memcpy(freshness_.board_id, expected.board_id,
               sizeof(freshness_.board_id));
        freshness_.running_rescue = expected.rescue;
        freshness_.primary_partition = expected.primary_image;
        freshness_.authorized_target = intent.target;
        freshness_.maintenance_intent_generation =
            expected.maintenance_intent.generation;
        freshness_.hardware_hardening_flags =
            kMigrationRequiredHardwareHardeningFlags;
        freshness_.running_from_rescue = true;
        freshness_.compiled_role2_descriptor_verified = true;
        freshness_.hardware_security_production_authorization_allowed = true;
        freshness_.product_ca_path_verified_against_compiled_anchor = true;
        freshness_.single_board_uri_san_verified = true;
        freshness_.stored_sta_profile_present = true;
        freshness_.stored_sta_associated = true;
        freshness_.active_normal_services = 0;
        memcpy(freshness_.product_ca_spki_digest,
               certificate.product_ca_spki_sha256,
               sizeof(freshness_.product_ca_spki_digest));
        memcpy(freshness_.tls_uri_san_digest,
               certificate.board_uri_san_sha256,
               sizeof(freshness_.tls_uri_san_digest));
        memcpy(freshness_.ota_public_key_digest, ota_key_digest,
               sizeof(freshness_.ota_public_key_digest));
        const bool scope_ok = calculateRescueDiscoveryScopeHash(
            expected.board_id, state.board_epoch, state.pairing.epoch,
            state.pairing.credential_generation,
            expected.maintenance_intent.generation,
            freshness_.discovery_scope_hash);
        const bool capability_ok = scope_ok &&
            platformBuildRunningRescueCapability(
                expected.rescue,
                freshness_.running_rescue_capability);
        const bool hardware_ok = capability_ok &&
            buildProductionHardwareIdentity(
            hardware, boot_observation, expected,
            freshness_.hardware_identity_sha256);
        expected_ = expected;
        ready_ = hardware_ok;
        CryptoProvider::secureZero(ota_key_digest,
                                   sizeof(ota_key_digest));
        CryptoProvider::secureZero(&anchor, sizeof(anchor));
        CryptoProvider::secureZero(&certificate, sizeof(certificate));
        if (!ready_) clearObservation();
        return ready_;
    }

    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind receipt_kind,
        const MigrationAuthorityRecord &expected
    ) override {
        return ready_ &&
            purpose == MigrationEvidencePurpose::CurrentRescueImage &&
            receipt_kind == MigrationReceiptKind::ParkedRescue &&
            expected.record_generation == expected_.record_generation &&
            memcmp(expected.board_id, expected_.board_id,
                   sizeof(expected.board_id)) == 0 &&
            platformMigrationRescueImageMatches(expected.rescue) &&
            platformMigrationPrimaryImageMatches(expected.primary_image);
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &,
        OperationalInstallFreshness &freshness
    ) override {
        CryptoProvider::secureZero(&freshness, sizeof(freshness));
        return false;
    }

    bool attestRescueOtaPreTlsFreshness(
        const MigrationAuthorityRecord &expected,
        RescueOtaPreTlsFreshness &freshness
    ) override {
        CryptoProvider::secureZero(&freshness, sizeof(freshness));
        if (!ready_ ||
            expected.record_generation != expected_.record_generation ||
            memcmp(expected.board_id, expected_.board_id,
                   sizeof(expected.board_id)) != 0 ||
            !verifyMigrationEvidence(
                MigrationEvidencePurpose::CurrentRescueImage,
                MigrationReceiptKind::ParkedRescue, expected)) {
            return false;
        }
        freshness = freshness_;
        return true;
    }

    void clear() {
        clearObservation();
        boot_session_nonce_ = 0;
        observation_sequence_ = 0;
        hardware_observation_sequence_ = 0;
    }

    uint64_t observationSequence() const { return observation_sequence_; }
    uint64_t hardwareObservationSequence() const {
        return hardware_observation_sequence_;
    }
    bool active() const { return ready_; }

    bool runtimeObservation(RescueOtaRuntimeObservation &output) const {
        CryptoProvider::secureZero(&output, sizeof(output));
        if (!ready_) return false;
        output.board_epoch = expected_.board_epoch;
        output.boot_session_nonce = freshness_.boot_session_nonce;
        output.session_observation_sequence =
            freshness_.observation_sequence;
        output.hardware_observation_sequence =
            freshness_.hardware_observation_sequence;
        memcpy(output.board_id, expected_.board_id,
               sizeof(output.board_id));
        output.hardware_hardening_flags =
            freshness_.hardware_hardening_flags;
        memcpy(output.hardware_identity_sha256,
               freshness_.hardware_identity_sha256,
               sizeof(output.hardware_identity_sha256));
        output.running_rescue = expected_.rescue;
        output.running_rescue_capability =
            freshness_.running_rescue_capability;
        output.primary_partition = expected_.primary_image;
        output.running_from_rescue = true;
        output.stored_sta_profile_present = true;
        output.stored_sta_associated = true;
        output.active_normal_services = 0;
        return true;
    }

private:
    void clearObservation() {
        ready_ = false;
        CryptoProvider::secureZero(&expected_, sizeof(expected_));
        CryptoProvider::secureZero(&freshness_, sizeof(freshness_));
    }

    bool ready_;
    MigrationAuthorityRecord expected_;
    RescueOtaPreTlsFreshness freshness_;
    uint64_t boot_session_nonce_;
    uint64_t observation_sequence_;
    uint64_t hardware_observation_sequence_;
};

// Post-authentication evidence is intentionally a separate object from the
// pre-TLS verifier.  It is armed only from the authority-sealed binding plus
// the transport's exporter/challenge observations, and remains usable only
// for the immediate permit/admission/journal continuation.
class ProductionRescueOperationalInstallEvidenceVerifier final
    : public MigrationEvidenceVerifier {
public:
    ProductionRescueOperationalInstallEvidenceVerifier()
        : ready_(false), expected_{}, freshness_{} {}

    ~ProductionRescueOperationalInstallEvidenceVerifier() override {
        clear();
    }

    bool begin(
        const MigrationAuthorityRecord &expected,
        const MigrationOperationalIntentRecord &intent,
        const RescueOtaSessionBinding &binding,
        const RescueTransportAuthenticatedInstallContext &transport,
        const HardwareSecurityStatus &hardware,
        const OtaBootObservation &boot_observation,
        uint64_t observation_sequence,
        uint64_t hardware_observation_sequence
    ) {
        clear();
        RescueTransportExporterBinding sealed_transport = {};
        OtaImageCapabilityBinding rescue_capability = {};
        const bool binding_projected =
            makeRescueTransportExporterBinding(binding, sealed_transport);
        const bool exact_transport = binding_projected &&
            exporterBindingEqual(
                sealed_transport, transport.pre_tls_binding) &&
            transport.client_id != 0 &&
            transport.resolved_peer_ipv4 != 0 &&
            bytesNonzero(transport.tls_transcript_sha256,
                         sizeof(transport.tls_transcript_sha256)) &&
            bytesNonzero(transport.tls_session_nonce,
                         sizeof(transport.tls_session_nonce)) &&
            bytesNonzero(transport.challenge_sha256,
                         sizeof(transport.challenge_sha256));
        const bool exact_root = expected.phase == MigrationPhase::CutoverArmed &&
            binding.authority_serial != 0 &&
            binding.authority_serial ==
                transport.pre_tls_binding.authority_serial &&
            binding.board_epoch == expected.board_epoch &&
            binding.board_epoch == intent.board_epoch &&
            binding.maintenance_intent_generation ==
                expected.maintenance_intent.generation &&
            binding.boot_session_nonce != 0 &&
            binding.boot_session_nonce ==
                boot_observation.current_boot_session_nonce &&
            binding.credential_epoch != 0 &&
            binding.credential_generation != 0 &&
            binding.credential_key_id != 0 &&
            CryptoProvider::constantTimeEqual(
                binding.board_id, expected.board_id,
                sizeof(binding.board_id)) &&
            CryptoProvider::constantTimeEqual(
                intent.board_id, expected.board_id,
                sizeof(expected.board_id)) &&
            CryptoProvider::constantTimeEqual(
                binding.rescue_image_digest,
                expected.rescue.image_sha256,
                sizeof(binding.rescue_image_digest)) &&
            CryptoProvider::constantTimeEqual(
                binding.intended_target_image_digest,
                intent.target.image_sha256,
                sizeof(binding.intended_target_image_digest)) &&
            CryptoProvider::constantTimeEqual(
                binding.intended_verified_manifest_digest,
                intent.target.verified_manifest_sha256,
                sizeof(binding.intended_verified_manifest_digest));
        const bool exact_boot = hardware.productionAuthorizationAllowed() &&
            boot_observation.status == OtaObservationStatus::Complete &&
            boot_observation.hardware_secure_floor_status ==
                OtaHardwareSecureFloorStatus::Complete &&
            boot_observation.hardware_secure_floor ==
                expected.secure_floor.observed_hardware_secure_floor &&
            boot_observation.running_state == OtaPlatformImageState::Valid &&
            boot_observation.running_image.evidence_status ==
                OtaImageEvidenceStatus::Verified &&
            boot_observation.running_image.software_version ==
                expected.rescue.software_version &&
            boot_observation.running_image.secure_version ==
                expected.rescue.secure_version &&
            CryptoProvider::constantTimeEqual(
                boot_observation.running_image.image_digest,
                expected.rescue.image_sha256,
                sizeof(expected.rescue.image_sha256));
        const bool live_images = exact_transport && exact_root && exact_boot &&
            observation_sequence != 0 &&
            hardware_observation_sequence != 0 &&
            platformBuildRunningRescueCapability(
                expected.rescue, rescue_capability) &&
            platformMigrationPrimaryImageMatches(expected.primary_image) &&
            buildProductionHardwareIdentity(
                hardware, boot_observation, expected,
                freshness_.hardware_identity_sha256);
        CryptoProvider::secureZero(
            &sealed_transport, sizeof(sealed_transport));
        if (!live_images) {
            CryptoProvider::secureZero(
                &rescue_capability, sizeof(rescue_capability));
            clear();
            return false;
        }

        freshness_.pre_tls_admission_serial = binding.authority_serial;
        freshness_.boot_session_nonce = binding.boot_session_nonce;
        freshness_.observation_sequence = observation_sequence;
        freshness_.credential_epoch = binding.credential_epoch;
        freshness_.credential_generation = binding.credential_generation;
        freshness_.credential_key_id = binding.credential_key_id;
        memcpy(freshness_.controller_credential_id,
               binding.controller_credential_id,
               sizeof(freshness_.controller_credential_id));
        memcpy(freshness_.controller_token_verifier,
               binding.controller_token_verifier,
               sizeof(freshness_.controller_token_verifier));
        memcpy(freshness_.session_nonce,
               transport.tls_session_nonce,
               sizeof(freshness_.session_nonce));
        memcpy(freshness_.tls_transcript_sha256,
               transport.tls_transcript_sha256,
               sizeof(freshness_.tls_transcript_sha256));
        memcpy(freshness_.challenge_sha256,
               transport.challenge_sha256,
               sizeof(freshness_.challenge_sha256));
        memcpy(freshness_.running_rescue_sha256,
               expected.rescue.image_sha256,
               sizeof(freshness_.running_rescue_sha256));
        freshness_.running_rescue_capability = rescue_capability;
        freshness_.authorized_target = intent.target;
        freshness_.hardware_observation_sequence =
            hardware_observation_sequence;
        freshness_.hardware_hardening_flags =
            kMigrationRequiredHardwareHardeningFlags;
        expected_ = expected;
        ready_ = true;
        CryptoProvider::secureZero(
            &rescue_capability, sizeof(rescue_capability));
        return true;
    }

    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind receipt_kind,
        const MigrationAuthorityRecord &expected
    ) override {
        const bool purpose_allowed =
            purpose == MigrationEvidencePurpose::CurrentRescueImage ||
            purpose == MigrationEvidencePurpose::OperationalInstall;
        const bool receipt_allowed =
            receipt_kind == MigrationReceiptKind::Maintenance ||
            receipt_kind == MigrationReceiptKind::Recovery ||
            (purpose == MigrationEvidencePurpose::CurrentRescueImage &&
             receipt_kind == MigrationReceiptKind::ParkedRescue);
        return ready_ && purpose_allowed && receipt_allowed &&
            expected.phase == MigrationPhase::CutoverArmed &&
            expected.record_generation == expected_.record_generation &&
            expected.board_epoch == expected_.board_epoch &&
            CryptoProvider::constantTimeEqual(
                expected.board_id, expected_.board_id,
                sizeof(expected.board_id)) &&
            platformMigrationRescueImageMatches(expected.rescue) &&
            platformMigrationPrimaryImageMatches(expected.primary_image);
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &expected,
        OperationalInstallFreshness &freshness
    ) override {
        CryptoProvider::secureZero(&freshness, sizeof(freshness));
        const MigrationReceiptKind kind =
            expected.maintenance_ota.phase == MigrationBoundOtaPhase::
                    RescueMaintenanceConfirmed
                ? MigrationReceiptKind::Maintenance
                : MigrationReceiptKind::Recovery;
        if (!verifyMigrationEvidence(
                MigrationEvidencePurpose::OperationalInstall,
                kind, expected)) {
            return false;
        }
        freshness = freshness_;
        return true;
    }

    bool attestRescueOtaPreTlsFreshness(
        const MigrationAuthorityRecord &,
        RescueOtaPreTlsFreshness &freshness
    ) override {
        CryptoProvider::secureZero(&freshness, sizeof(freshness));
        return false;
    }

    bool runtimeObservation(RescueOtaRuntimeObservation &output) const {
        CryptoProvider::secureZero(&output, sizeof(output));
        if (!ready_) return false;
        output.board_epoch = expected_.board_epoch;
        output.boot_session_nonce = freshness_.boot_session_nonce;
        output.session_observation_sequence =
            freshness_.observation_sequence;
        output.hardware_observation_sequence =
            freshness_.hardware_observation_sequence;
        memcpy(output.board_id, expected_.board_id,
               sizeof(output.board_id));
        output.hardware_hardening_flags =
            freshness_.hardware_hardening_flags;
        memcpy(output.hardware_identity_sha256,
               freshness_.hardware_identity_sha256,
               sizeof(output.hardware_identity_sha256));
        output.running_rescue = expected_.rescue;
        output.running_rescue_capability =
            freshness_.running_rescue_capability;
        output.primary_partition = expected_.primary_image;
        output.running_from_rescue = true;
        output.stored_sta_profile_present = true;
        output.stored_sta_associated = true;
        output.active_normal_services = 0;
        return true;
    }

    void clear() {
        ready_ = false;
        CryptoProvider::secureZero(&expected_, sizeof(expected_));
        CryptoProvider::secureZero(&freshness_, sizeof(freshness_));
    }

    bool active() const { return ready_; }

private:
    bool ready_;
    MigrationAuthorityRecord expected_;
    OperationalInstallFreshness freshness_;
};

EspMigrationEvidenceVerifier::EspMigrationEvidenceVerifier()
    : journal_store_(nullptr), journal_{}, ready_(false) {
    initializeOtaJournalNone(journal_);
}

bool EspMigrationEvidenceVerifier::begin(
    AtomicOtaJournalStore &journal_store,
    const OtaJournalRecord &journal
) {
    journal_store_ = nullptr;
    initializeOtaJournalNone(journal_);
    ready_ = false;
    if (!journal_store.loaded() || journal_store.quarantined() ||
        validateOtaJournalRecord(journal) != OtaJournalStatus::Ok) {
        return false;
    }
    journal_store_ = &journal_store;
    journal_ = journal;
    ready_ = true;
    return true;
}

bool EspMigrationEvidenceVerifier::verifyMigrationEvidence(
    MigrationEvidencePurpose purpose,
    MigrationReceiptKind receipt_kind,
    const MigrationAuthorityRecord &expected
) {
    if (!ready_ || journal_store_ == nullptr ||
        !journal_store_->loaded() || journal_store_->quarantined() ||
        validateOtaJournalRecord(journal_) != OtaJournalStatus::Ok) {
        return false;
    }

    // This adapter is the boot-time current-rescue verifier. Receipt
    // publication, cutover and authenticated operational-install freshness
    // have dedicated same-frame platform owners; accepting those purposes
    // here would turn a boot observation into a reusable mutation boolean.
    if (purpose != MigrationEvidencePurpose::CurrentRescueImage ||
        receipt_kind != MigrationReceiptKind::ParkedRescue ||
        !phaseHasParkedRescue(expected.phase)) {
        return false;
    }

    // Performs a fresh full-partition hash, VALID-state observation and exact
    // signed capability-descriptor comparison on every invocation.
    return platformMigrationRescueImageMatches(expected.rescue);
}

bool EspMigrationEvidenceVerifier::attestOperationalInstallFreshness(
    const MigrationAuthorityRecord &expected,
    OperationalInstallFreshness &freshness
) {
    (void)expected;
    CryptoProvider::secureZero(&freshness, sizeof(freshness));
    // A normal boot has no authenticated role-2 TLS session, challenge or
    // hardware-observation sequence and therefore cannot mint this proof.
    return false;
}

namespace {

constexpr size_t kProductionMigrationBootGuardOwnedBytes = 14808U;
constexpr size_t kRole2AuthenticatedInstallWorkingSetBytes = 5472U;
constexpr size_t kRole2RescueServiceStartWorkingSetBytes = 2368U;
// With PSRAM in the address map GCC correctly refuses to claim that a 32-bit
// atomic is lock-free for *every possible pointer*.  RangeLink never places
// these words in PSRAM: the owner is static internal DRAM and Impl is obtained
// with MALLOC_CAP_INTERNAL.  Validate that concrete address contract before
// any lifecycle atomic instead of asking about an unconstrained nullptr.
bool internalAtomicWord(const uint32_t *word) {
    return word != nullptr && esp_ptr_internal(word) &&
        (reinterpret_cast<uintptr_t>(word) % alignof(uint32_t)) == 0U;
}

// All large post-auth evidence objects live in one process-lifetime INTERNAL
// allocation. The typed lease is held only for the synchronous authority ->
// coordinator handoff, so aliases and recursive admission fail closed and no
// per-install allocation can occur after authentication.
struct Role2AuthenticatedInstallWorkingSet final {
    V5ProtectedRootObservation protected_root;
    EspOtaCoordinatorPlatform observation_platform;
    OtaBootObservation fresh_observation;
    OtaTerminalReceipt maintenance_receipt;
    VerifiedOtaTerminalReceipt verified_receipt;
    uint8_t pre_tls_authority_sha[kV5DigestBytes];
    V5LoadedCapsuleEvidence acceptance_capsule;
    OtaDurableAuthorityAcceptance acceptance;
    MigrationAuthorityMetadata accepted_metadata;
    MigrationLifecycleAttestation lifecycle_attestation;
    V5LoadedCapsuleEvidence runtime_capsule;
    MigrationRuntimeEvidence runtime_evidence;
    MigrationOperationalInstallPermit install_permit;
    MigrationRescueOtaSessionAdmission install_admission;
    RescueOtaRuntimeObservation install_runtime;

    Role2AuthenticatedInstallWorkingSet()
        : protected_root{}, observation_platform{}, fresh_observation{},
          maintenance_receipt{}, verified_receipt{},
          pre_tls_authority_sha{}, acceptance_capsule{}, acceptance{},
          accepted_metadata{}, lifecycle_attestation{}, runtime_capsule{},
          runtime_evidence{}, install_permit{}, install_admission{},
          install_runtime{} {}
};

struct Role2RescueServiceStartWorkingSet final {
    MigrationLifecycleAttestation lifecycle_attestation;
    V5LoadedCapsuleEvidence capsule_evidence;
    MigrationRuntimeEvidence runtime_evidence;
    EspOtaCoordinatorPlatform observation_workspace_probe;
    RescueOtaSessionBinding binding;
    RescueOtaSessionAdmission admission;
    RescueOtaRuntimeObservation runtime_observation;

    Role2RescueServiceStartWorkingSet()
        : lifecycle_attestation{}, capsule_evidence{}, runtime_evidence{},
          observation_workspace_probe{}, binding{}, admission{},
          runtime_observation{} {}
};

static_assert(
    sizeof(Role2AuthenticatedInstallWorkingSet) ==
        kRole2AuthenticatedInstallWorkingSetBytes,
    "Role-2 authenticated-install INTERNAL projection changed");
static_assert(
    sizeof(Role2RescueServiceStartWorkingSet) ==
        kRole2RescueServiceStartWorkingSetBytes,
    "Role-2 service-start INTERNAL projection changed");

using Role2AuthenticatedInstallWorkingSetOwner =
    Role2RescueWorkingSetOwner<Role2AuthenticatedInstallWorkingSet>;
using Role2RescueServiceStartWorkingSetOwner =
    Role2RescueWorkingSetOwner<Role2RescueServiceStartWorkingSet>;

void *allocateMigrationBootGuardStorage(size_t bytes, size_t alignment) {
    if (bytes == 0U || alignment == 0U ||
        (alignment & (alignment - 1U)) != 0U) {
        return nullptr;
    }
    void *const storage = heap_caps_aligned_alloc(
        alignment, bytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (storage == nullptr) return nullptr;
    if ((reinterpret_cast<uintptr_t>(storage) % alignment) != 0U) {
        CryptoProvider::secureZero(storage, bytes);
        heap_caps_free(storage);
        return nullptr;
    }
    CryptoProvider::secureZero(storage, bytes);
    return storage;
}

void releaseMigrationBootGuardStorage(void *storage, size_t bytes) {
    if (storage == nullptr) return;
    CryptoProvider::secureZero(storage, bytes);
    heap_caps_free(storage);
}

void *allocateRole2AuthenticatedInstallWorkingSet(void *, size_t bytes) {
#if RANGELINK_OTA_IMAGE_ROLE == 2
    return allocateMigrationBootGuardStorage(bytes, alignof(uint64_t));
#else
    // Only the Role-2 rescue image owns these working sets.  Refusing the
    // allocation here, instead of skipping the reservation at the call site,
    // keeps the owner's scrub/release dispatch bound to exactly these three
    // functions in every role projection: a projection that never takes their
    // address would emit an indirect release call with no target at all, which
    // is unbounded rather than absent.  The observable state is unchanged --
    // `reserve()` fails, `ready()` stays false, and no heap is consumed.
    (void)bytes;
    return nullptr;
#endif
}

void scrubRole2AuthenticatedInstallWorkingSet(
    void *, void *memory, size_t bytes
) {
    if (memory != nullptr && bytes != 0U) {
        CryptoProvider::secureZero(memory, bytes);
    }
}

void releaseRole2AuthenticatedInstallWorkingSet(
    void *, void *memory
) {
    if (memory != nullptr) heap_caps_free(memory);
}

const Role2AuthenticatedInstallWorkingSetOwner::Operations
    kRole2AuthenticatedInstallWorkingSetOperations = {
        nullptr,
        &allocateRole2AuthenticatedInstallWorkingSet,
        &scrubRole2AuthenticatedInstallWorkingSet,
        &releaseRole2AuthenticatedInstallWorkingSet,
    };

const Role2RescueServiceStartWorkingSetOwner::Operations
    kRole2RescueServiceStartWorkingSetOperations = {
        nullptr,
        &allocateRole2AuthenticatedInstallWorkingSet,
        &scrubRole2AuthenticatedInstallWorkingSet,
        &releaseRole2AuthenticatedInstallWorkingSet,
    };

} // namespace

struct ProductionMigrationBootGuard::Impl {
    AtomicMigrationLifecycleLatch lifecycle;
    AtomicMigrationAuthorityStore authority_store;
    AtomicV5CapsuleStore capsule_store;
    AtomicMigrationOperationalIntentStore operational_intent_store;
    EspMigrationEvidenceVerifier evidence;
    ProductionRescueOtaPreTlsEvidenceVerifier rescue_pre_tls_evidence;
    ProductionRescueOperationalInstallEvidenceVerifier
        rescue_operational_evidence;
    MigrationAuthorityRecord authority;
    MigrationAuthorityMetadata authority_metadata;
    V5CapsuleMetadata capsule_metadata;
    MigrationOperationalIntentEvidence operational_intent_evidence;
    Role2RescueServiceStartWorkingSetOwner service_start_working_set;
    Role2AuthenticatedInstallWorkingSetOwner install_working_set;
    RescueOtaSessionBinding rescue_binding;
    HardwareSecurityStatus rescue_hardware;
    OtaBootObservation rescue_boot_observation;
    OtaJournalRecord ota_journal;
    MigrationBootPolicy boot_policy;
    Phase2Role2ProtectedRoot protected_root;
    PlatformMigrationStatus platform_status;
    bool normal_ready;
    bool maintenance_ready;
    bool rescue_service_ready;
    bool quarantined;
    bool begin_started;
    bool bootstrap_retry_allowed;
    bool bootstrap_path_observed;
    bool rescue_service_started;
    bool authenticated_install_started;
    uint64_t v5_root_observation_serial;
    bool v5_root_observation_outstanding;
    alignas(uint32_t) uint32_t operation_active;
    uint64_t post_auth_observation_sequence;
    uint64_t post_auth_hardware_sequence;
    PersistentState *transient_state_slot;
    AtomicPersistentStore *legacy_store;
    StateBlobStore *legacy_blobs;
    AtomicOtaJournalStore *ota_journal_store;
    OtaJournalBlobStore *ota_journal_blobs;
    V5CapsuleBlobStore *capsule_blobs;
    MigrationAuthorityBlobStore *authority_blobs;
    MigrationAuthorityCommitJournal *authority_journal;
    MigrationLifecycleBlobStore *lifecycle_blobs;
    MigrationOperationalIntentBlobStore *operational_intent_blobs;
    ProductionOtaBootGuard *ota_observation_workspace_owner;

    Impl()
        : lifecycle{}, authority_store{}, capsule_store{},
          operational_intent_store{}, evidence{}, rescue_pre_tls_evidence{},
          rescue_operational_evidence{},
          authority{}, authority_metadata{}, capsule_metadata{},
          operational_intent_evidence{}, service_start_working_set{},
          install_working_set{},
          rescue_binding{},
          rescue_hardware{}, rescue_boot_observation{}, ota_journal{},
          boot_policy{MigrationBootMode::Quarantined, false, false},
          protected_root(Phase2Role2ProtectedRoot::Unavailable),
          platform_status(PlatformMigrationStatus::Quarantined),
          normal_ready(false), maintenance_ready(false),
          rescue_service_ready(false), quarantined(true),
          begin_started(false), bootstrap_retry_allowed(false),
          bootstrap_path_observed(false),
          rescue_service_started(false), authenticated_install_started(false),
          v5_root_observation_serial(0),
          v5_root_observation_outstanding(false),
          operation_active(0),
          post_auth_observation_sequence(0),
          post_auth_hardware_sequence(0),
          transient_state_slot(nullptr), legacy_store(nullptr),
          legacy_blobs(nullptr), ota_journal_store(nullptr),
          ota_journal_blobs(nullptr),
          capsule_blobs(nullptr), authority_blobs(nullptr),
          authority_journal(nullptr), lifecycle_blobs(nullptr),
          operational_intent_blobs(nullptr),
          ota_observation_workspace_owner(nullptr) {
        initializeOtaJournalNone(ota_journal);
        // Reserved unconditionally.  Non-Role-2 projections refuse the
        // allocation inside the operations table, so `ready()` stays false
        // exactly as before while the release path keeps one exact target set.
        (void)service_start_working_set.reserve(
            kRole2RescueServiceStartWorkingSetOperations);
        (void)install_working_set.reserve(
            kRole2AuthenticatedInstallWorkingSetOperations);
    }

    void resetOutcome() {
        CryptoProvider::secureZero(&authority, sizeof(authority));
        CryptoProvider::secureZero(
            &authority_metadata, sizeof(authority_metadata));
        CryptoProvider::secureZero(&capsule_metadata,
                                   sizeof(capsule_metadata));
        operational_intent_evidence.clear();
        rescue_operational_evidence.clear();
        CryptoProvider::secureZero(&rescue_binding,
                                   sizeof(rescue_binding));
        CryptoProvider::secureZero(&rescue_hardware,
                                   sizeof(rescue_hardware));
        CryptoProvider::secureZero(&rescue_boot_observation,
                                   sizeof(rescue_boot_observation));
        initializeOtaJournalNone(ota_journal);
        boot_policy = {MigrationBootMode::Quarantined, false, false};
        protected_root = Phase2Role2ProtectedRoot::Unavailable;
        platform_status = PlatformMigrationStatus::Quarantined;
        normal_ready = false;
        maintenance_ready = false;
        rescue_service_ready = false;
        rescue_service_started = false;
        authenticated_install_started = false;
        v5_root_observation_outstanding = false;
        post_auth_observation_sequence = 0;
        post_auth_hardware_sequence = 0;
        quarantined = true;
        capsule_blobs = nullptr;
        authority_blobs = nullptr;
        authority_journal = nullptr;
        lifecycle_blobs = nullptr;
        operational_intent_blobs = nullptr;
        ota_observation_workspace_owner = nullptr;
        transient_state_slot = nullptr;
        legacy_store = nullptr;
        legacy_blobs = nullptr;
        ota_journal_store = nullptr;
        ota_journal_blobs = nullptr;
    }
};

ProductionMigrationBootGuard::ProductionMigrationBootGuard()
    : impl_(nullptr), begin_state_(0), release_state_(0) {}

ProductionMigrationBootGuard::~ProductionMigrationBootGuard() {
    Impl *const prior = impl_;
    impl_ = nullptr;
    if (internalAtomicWord(&release_state_)) {
        __atomic_store_n(&release_state_, UINT32_C(2), __ATOMIC_RELEASE);
    }
    if (prior == nullptr) return;
    prior->~Impl();
    releaseMigrationBootGuardStorage(prior, sizeof(Impl));
}

ProductionMigrationBootGuardReleaseStatus
ProductionMigrationBootGuard::releaseAfterNormalRuntimeHandoff() {
    return releaseOwnedImplementation(false);
}

ProductionMigrationLegacyBootHandoffReceipt
ProductionMigrationBootGuard::releaseLegacyBootDecisionBeforeOta() {
#if RANGELINK_OTA_IMAGE_ROLE == 1
    const ProductionMigrationBootGuardReleaseStatus status =
        releaseOwnedImplementation(true);
#else
    const ProductionMigrationBootGuardReleaseStatus status =
        ProductionMigrationBootGuardReleaseStatus::InvalidState;
#endif
    return ProductionMigrationLegacyBootHandoffReceipt(
        status,
        status == ProductionMigrationBootGuardReleaseStatus::Released);
}

ProductionMigrationBootGuardReleaseStatus
ProductionMigrationBootGuard::releaseOwnedImplementation(
    bool reject_bootstrap_path
) {
    if (!internalAtomicWord(&release_state_) ||
        !internalAtomicWord(&begin_state_) ||
        (impl_ != nullptr && !internalAtomicWord(&impl_->operation_active))) {
        return ProductionMigrationBootGuardReleaseStatus::InvalidState;
    }
    uint32_t expected_live = 0;
    if (!__atomic_compare_exchange_n(
            &release_state_, &expected_live, UINT32_C(1), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return expected_live == UINT32_C(2)
            ? ProductionMigrationBootGuardReleaseStatus::AlreadyReleased
            : ProductionMigrationBootGuardReleaseStatus::Busy;
    }
    struct ScopedReleaseClaim final {
        uint32_t &state;
        bool committed;
        ~ScopedReleaseClaim() {
            __atomic_store_n(
                &state, committed ? UINT32_C(2) : UINT32_C(0),
                __ATOMIC_RELEASE);
        }
    } claim{release_state_, false};

    Impl *const prior = impl_;
    const bool final_boot_decision_valid = prior != nullptr &&
        __atomic_load_n(&begin_state_, __ATOMIC_ACQUIRE) == UINT32_C(1) &&
        prior->begin_started && !prior->bootstrap_retry_allowed &&
        prior->platform_status == PlatformMigrationStatus::LegacyAllowed &&
        prior->boot_policy.mode == MigrationBootMode::LegacyV4 &&
        prior->protected_root == Phase2Role2ProtectedRoot::LegacyV4;
    const ProductionMigrationBootGuardReleaseFacts facts = {
        prior != nullptr,
        prior != nullptr && prior->bootstrap_path_observed,
        prior != nullptr && __atomic_load_n(
            &prior->operation_active, __ATOMIC_ACQUIRE) != 0U,
        prior != nullptr && prior->service_start_working_set.busy(),
        prior != nullptr && prior->install_working_set.busy(),
        prior != nullptr && prior->normal_ready,
        prior != nullptr && prior->maintenance_ready,
        prior != nullptr && prior->rescue_service_ready,
        prior != nullptr && prior->rescue_service_started,
        prior != nullptr && prior->authenticated_install_started,
        prior != nullptr && prior->v5_root_observation_outstanding,
        prior != nullptr && prior->rescue_pre_tls_evidence.active(),
        prior != nullptr && prior->rescue_operational_evidence.active(),
        prior != nullptr &&
            prior->ota_observation_workspace_owner != nullptr,
        prior == nullptr || prior->quarantined,
        final_boot_decision_valid,
    };
    const ProductionMigrationBootGuardReleaseStatus decision =
        reject_bootstrap_path
        ? productionMigrationLegacyBootHandoffReleaseDecision(facts)
        : productionMigrationBootGuardReleaseDecision(facts);
    if (decision ==
            ProductionMigrationBootGuardReleaseStatus::AlreadyReleased) {
        claim.committed = true;
        return decision;
    }
    if (decision != ProductionMigrationBootGuardReleaseStatus::Released) {
        return decision;
    }

    uint32_t expected_inactive = 0;
    if (!__atomic_compare_exchange_n(
            &prior->operation_active, &expected_inactive, UINT32_C(2), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return ProductionMigrationBootGuardReleaseStatus::Busy;
    }
    impl_ = nullptr;
    prior->~Impl();
    releaseMigrationBootGuardStorage(prior, sizeof(Impl));
    claim.committed = true;
    return ProductionMigrationBootGuardReleaseStatus::Released;
}

bool ProductionMigrationBootGuard::begin(
    PersistentState &state,
    AtomicPersistentStore &legacy_store,
    StateBlobStore &legacy_blobs,
    V5CapsuleBlobStore &capsule_blobs,
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    MigrationLifecycleBlobStore &lifecycle_blobs,
    MigrationOperationalIntentBlobStore &operational_intent_blobs,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    const OtaJournalRecord &journal,
    AtomicPersistentStore::ScratchLease &scratch_lease
) {
    if (!internalAtomicWord(&release_state_) ||
        !internalAtomicWord(&begin_state_)) {
        return false;
    }
    if (__atomic_load_n(&release_state_, __ATOMIC_ACQUIRE) != 0U) {
        return false;
    }
    if (impl_ == nullptr) {
        uint32_t expected_unstarted = 0;
        if (!__atomic_compare_exchange_n(
                &begin_state_, &expected_unstarted, UINT32_C(1), false,
                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return false;
        }

        // The exact role-selected object graph is reserved before any
        // persistent load, physical observation, evidence issue or durable
        // mutation. A failed reserve is latched for this boot and leaves no
        // live allocation. The sole pristine-bootstrap retry reuses this same
        // graph after the common OTA guard has durably seeded the roots.
        static_assert(sizeof(Impl) == kProductionMigrationBootGuardOwnedBytes,
                      "migration boot-guard INTERNAL owner size changed");
        void *const storage = allocateMigrationBootGuardStorage(
            sizeof(Impl), alignof(Impl));
        if (storage == nullptr) return false;
        Impl *const candidate = new (storage) Impl();
#if RANGELINK_OTA_IMAGE_ROLE == 2
        if (!candidate->service_start_working_set.ready() ||
            candidate->service_start_working_set.busy() ||
            !candidate->install_working_set.ready() ||
            candidate->install_working_set.busy()) {
            candidate->~Impl();
            releaseMigrationBootGuardStorage(candidate, sizeof(Impl));
            return false;
        }
#endif
        impl_ = candidate;
    } else if (__atomic_load_n(&begin_state_, __ATOMIC_ACQUIRE) !=
               UINT32_C(1)) {
        return false;
    }

    uint32_t expected_inactive = 0;
    if (!__atomic_compare_exchange_n(
            &impl_->operation_active, &expected_inactive, UINT32_C(1), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return false;
    }
    struct ScopedBeginOperation final {
        uint32_t &active;
        ~ScopedBeginOperation() {
            __atomic_store_n(&active, UINT32_C(0), __ATOMIC_RELEASE);
        }
    } begin_operation{impl_->operation_active};
#if RANGELINK_OTA_IMAGE_ROLE == 2
    if (!impl_->service_start_working_set.ready() ||
        impl_->service_start_working_set.busy() ||
        !impl_->install_working_set.ready() ||
        impl_->install_working_set.busy()) {
        impl_->resetOutcome();
        impl_->platform_status = PlatformMigrationStatus::ResourceLimit;
        return false;
    }
#endif
    if (impl_->begin_started && !impl_->bootstrap_retry_allowed) {
        impl_->resetOutcome();
        impl_->platform_status = PlatformMigrationStatus::Quarantined;
        return false;
    }
    impl_->begin_started = true;
    impl_->bootstrap_retry_allowed = false;
    impl_->resetOutcome();
    impl_->capsule_blobs = &capsule_blobs;
    impl_->authority_blobs = &authority_blobs;
    impl_->authority_journal = &authority_journal;
    impl_->lifecycle_blobs = &lifecycle_blobs;
    impl_->operational_intent_blobs = &operational_intent_blobs;
    impl_->transient_state_slot = &state;
    impl_->legacy_store = &legacy_store;
    impl_->legacy_blobs = &legacy_blobs;
    impl_->ota_journal_store = &journal_store;
    impl_->ota_journal_blobs = &journal_blobs;
    impl_->ota_journal = journal;

    uint8_t *const workspace = scratch_lease.data();
    const size_t workspace_capacity = scratch_lease.capacity();
    if (!scratch_lease.valid() || workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes ||
        !legacy_store.ownsScratchLease(scratch_lease)) {
        impl_->platform_status = PlatformMigrationStatus::ResourceLimit;
        return false;
    }
    ScopedWorkspaceWipe wipe{workspace, workspace_capacity};
    const bool legacy_root_available =
        legacy_store.loaded() && !legacy_store.quarantined();

    if (!impl_->evidence.begin(journal_store, journal)) {
        impl_->platform_status = PlatformMigrationStatus::EvidenceFailure;
        return false;
    }

    const MigrationAuthorityStatus authority_status =
        impl_->authority_store.load(
            authority_blobs, authority_journal, workspace,
            workspace_capacity, impl_->authority,
            impl_->authority_metadata);
    CryptoProvider::secureZero(workspace, workspace_capacity);

    bool decoded_capsule_into_state = false;
    if (authority_status == MigrationAuthorityStatus::Ok &&
        impl_->authority.phase != MigrationPhase::Legacy) {
        const V5CapsuleStatus capsule_status =
            impl_->capsule_store.loadReferenced(
                capsule_blobs, impl_->authority.capsule, workspace,
                workspace_capacity, state, impl_->capsule_metadata);
        decoded_capsule_into_state = capsule_status == V5CapsuleStatus::Ok;
        if (capsule_status != V5CapsuleStatus::Ok ||
            state.board_epoch != impl_->authority.board_epoch ||
            memcmp(state.provisioning.board_id.bytes,
                   impl_->authority.board_id,
                   sizeof(impl_->authority.board_id)) != 0) {
            impl_->platform_status = capsule_status ==
                    V5CapsuleStatus::ResourceLimit
                ? PlatformMigrationStatus::ResourceLimit
                : PlatformMigrationStatus::CapsuleFailure;
            return false;
        }
    } else if (authority_status == MigrationAuthorityStatus::Ok &&
               !legacy_root_available) {
        // Legacy is the only phase in which a v4 root may identify itself.
        // A missing or quarantined v4 root cannot be replaced by caller state.
        impl_->platform_status = PlatformMigrationStatus::Quarantined;
        return false;
    }

    MigrationLifecycleStatus lifecycle_status =
        authority_status == MigrationAuthorityStatus::Ok
        ? impl_->lifecycle.load(lifecycle_blobs, impl_->authority.board_id)
        : legacy_root_available
            ? impl_->lifecycle.load(
                lifecycle_blobs, state.provisioning.board_id.bytes)
            : MigrationLifecycleStatus::InvalidArgument;

    // Absence is not a lifecycle attestation. Only the exact all-empty pair
    // is classified as a local bootstrap condition; every mixed empty/nonempty
    // state is inconsistent and fails closed.
    if (authority_status == MigrationAuthorityStatus::Empty) {
        if (legacy_root_available &&
            lifecycle_status == MigrationLifecycleStatus::Empty) {
            impl_->platform_status =
                PlatformMigrationStatus::BootstrapRequired;
            impl_->quarantined = false;
            impl_->bootstrap_path_observed = true;
            impl_->bootstrap_retry_allowed = true;
        } else {
            impl_->platform_status = PlatformMigrationStatus::AuthorityFailure;
        }
        return false;
    }
    if (authority_status != MigrationAuthorityStatus::Ok) {
        impl_->platform_status = authority_status ==
                MigrationAuthorityStatus::ResourceLimit
            ? PlatformMigrationStatus::ResourceLimit
            : PlatformMigrationStatus::AuthorityFailure;
        return false;
    }
    if (lifecycle_status == MigrationLifecycleStatus::Empty) {
        impl_->platform_status = PlatformMigrationStatus::LifecycleFailure;
        return false;
    }

    // Only a selected, non-forbidden record may repair its stale/torn peer.
    // ForbiddenRepairRequired requires a fresh authority-owned irreversible
    // permit and is deliberately not inferred or repaired by this boot guard.
    if (lifecycle_status == MigrationLifecycleStatus::Degraded &&
        impl_->lifecycle.loaded() &&
        impl_->lifecycle.state() != MigrationLifecycleState::LegacyForbidden) {
        lifecycle_status = impl_->lifecycle.repairRedundancy(lifecycle_blobs);
        if (lifecycle_status == MigrationLifecycleStatus::Ok) {
            lifecycle_status = impl_->lifecycle.load(
                lifecycle_blobs, impl_->authority.board_id);
        }
    }
    if (lifecycle_status != MigrationLifecycleStatus::Ok) {
        impl_->platform_status = PlatformMigrationStatus::LifecycleFailure;
        return false;
    }

    if (impl_->authority.phase == MigrationPhase::CutoverArmed) {
        const MigrationOperationalIntentStatus intent_status =
            impl_->operational_intent_store.loadForAuthority(
                operational_intent_blobs,
                impl_->authority.board_id,
                impl_->authority.board_epoch,
                impl_->authority,
                impl_->authority_metadata,
                impl_->operational_intent_evidence);
        if (intent_status != MigrationOperationalIntentStatus::Ok) {
            impl_->platform_status =
                PlatformMigrationStatus::OperationalIntentFailure;
            return false;
        }
    }

    if (!impl_->lifecycle.bindAuthorityStorage(
            authority_blobs, authority_journal, workspace,
            workspace_capacity)) {
        impl_->platform_status = PlatformMigrationStatus::LifecycleFailure;
        return false;
    }
    ScopedLifecycleBinding lifecycle_binding{&impl_->lifecycle};

    MigrationLifecycleAttestation lifecycle_attestation;
    const MigrationAuthorityStatus attestation_status =
        impl_->authority_store.issueLifecycleAttestation(
            impl_->lifecycle, lifecycle_attestation);
    if (attestation_status != MigrationAuthorityStatus::Ok) {
        impl_->platform_status = PlatformMigrationStatus::LifecycleFailure;
        return false;
    }

    V5LoadedCapsuleEvidence capsule_evidence;
    MigrationRuntimeEvidence runtime_evidence;
    V5LoadedCapsuleEvidence *policy_capsule = nullptr;
    MigrationRuntimeEvidence *policy_runtime = nullptr;
    if (impl_->authority.phase != MigrationPhase::Legacy) {
        const V5CapsuleStatus evidence_status =
            impl_->capsule_store.issueLoadedEvidence(
                capsule_blobs, workspace, workspace_capacity,
                capsule_evidence);
        if (evidence_status != V5CapsuleStatus::Ok) {
            impl_->platform_status = evidence_status ==
                    V5CapsuleStatus::ResourceLimit
                ? PlatformMigrationStatus::ResourceLimit
                : PlatformMigrationStatus::CapsuleFailure;
            return false;
        }

        if (phaseHasParkedRescue(impl_->authority.phase)) {
            const MigrationAuthorityStatus runtime_status =
                impl_->authority_store.verifyRuntimeEvidence(
                    impl_->evidence, capsule_evidence, workspace,
                    workspace_capacity, runtime_evidence);
            if (runtime_status != MigrationAuthorityStatus::Ok) {
                impl_->platform_status = runtime_status ==
                        MigrationAuthorityStatus::ResourceLimit
                    ? PlatformMigrationStatus::ResourceLimit
                    : runtime_status ==
                            MigrationAuthorityStatus::CapsuleMismatch
                        ? PlatformMigrationStatus::CapsuleFailure
                        : PlatformMigrationStatus::EvidenceFailure;
                return false;
            }
            policy_runtime = &runtime_evidence;
        } else {
            policy_capsule = &capsule_evidence;
        }
    }

    impl_->boot_policy = impl_->authority_store.currentBootPolicy(
        policy_capsule, policy_runtime, &lifecycle_attestation,
        workspace, workspace_capacity);
    impl_->protected_root = selectPhase2Role2ProtectedRoot(
        impl_->authority, impl_->lifecycle.state(), impl_->boot_policy,
        legacy_root_available);

    if (impl_->boot_policy.mode == MigrationBootMode::LegacyV4) {
        if (impl_->protected_root != Phase2Role2ProtectedRoot::LegacyV4) {
            impl_->platform_status = PlatformMigrationStatus::Quarantined;
            return false;
        }
        // Capsule decoding intentionally reused the single live state object.
        // A legacy-mode decision must restore and freshly validate the
        // authoritative v4 A/B root before normal service can start.
        if (decoded_capsule_into_state &&
            legacy_store.load(legacy_blobs, state, scratch_lease) !=
                StateCodecStatus::Ok) {
            impl_->platform_status = PlatformMigrationStatus::CapsuleFailure;
            return false;
        }
        impl_->platform_status = PlatformMigrationStatus::LegacyAllowed;
        impl_->normal_ready = true;
        impl_->quarantined = false;
        return true;
    }
    if (impl_->boot_policy.mode == MigrationBootMode::V5Maintenance) {
        if (impl_->protected_root ==
                Phase2Role2ProtectedRoot::Unavailable) {
            impl_->platform_status = PlatformMigrationStatus::Quarantined;
            return false;
        }
        impl_->platform_status = PlatformMigrationStatus::MaintenanceOnly;
        impl_->maintenance_ready = true;
        impl_->rescue_service_ready =
            impl_->protected_root ==
                Phase2Role2ProtectedRoot::V5CapsuleReadOnly &&
            impl_->operational_intent_evidence.valid();
        impl_->quarantined = false;
        return true;
    }
    if (impl_->boot_policy.mode == MigrationBootMode::V5Active) {
        // The frozen root is valid, but this compatibility executable still
        // has concrete v4 writers. Starting them would fork state behind the
        // authority, so treat this image/runtime mismatch as quarantine.
        impl_->platform_status =
            PlatformMigrationStatus::ActiveRuntimeUnavailable;
        return false;
    }

    impl_->platform_status = PlatformMigrationStatus::Quarantined;
    return false;
}

PlatformMigrationStatus ProductionMigrationBootGuard::status() const {
    return impl_ == nullptr ? PlatformMigrationStatus::ResourceLimit
                            : impl_->platform_status;
}

MigrationBootPolicy ProductionMigrationBootGuard::policy() const {
    const MigrationBootPolicy unavailable = {
        MigrationBootMode::Quarantined, false, false};
    return impl_ == nullptr ? unavailable : impl_->boot_policy;
}

Phase2Role2ProtectedRoot
ProductionMigrationBootGuard::protectedRoot() const {
    return impl_ == nullptr ? Phase2Role2ProtectedRoot::Unavailable
                            : impl_->protected_root;
}

bool ProductionMigrationBootGuard::healthy() const {
    return impl_ != nullptr && impl_->normal_ready && !impl_->quarantined;
}

bool ProductionMigrationBootGuard::maintenanceReady() const {
    return impl_ != nullptr && impl_->maintenance_ready &&
        !impl_->quarantined;
}

bool ProductionMigrationBootGuard::rescueServiceReady() const {
    return impl_ != nullptr && impl_->maintenance_ready &&
        impl_->rescue_service_ready && !impl_->quarantined;
}

bool ProductionMigrationBootGuard::issueV5ProtectedRootObservation(
    PersistentState &state,
    AtomicPersistentStore::ScratchLease &scratch_lease,
    V5ProtectedRootObservation &output
) {
    output.clear();
    if (impl_ == nullptr) return false;
    impl_->v5_root_observation_outstanding = false;
    if (!rescueServiceReady() || impl_->boot_policy.mode !=
            MigrationBootMode::V5Maintenance ||
        impl_->protected_root !=
            Phase2Role2ProtectedRoot::V5CapsuleReadOnly ||
        impl_->authority.phase != MigrationPhase::CutoverArmed ||
        impl_->transient_state_slot != &state ||
        impl_->legacy_store == nullptr ||
        !impl_->legacy_store->ownsScratchLease(scratch_lease) ||
        !scratch_lease.valid() || scratch_lease.data() == nullptr ||
        scratch_lease.capacity() < kV5CapsuleMaximumBytes ||
        impl_->capsule_blobs == nullptr ||
        impl_->authority_blobs == nullptr ||
        impl_->authority_journal == nullptr ||
        impl_->lifecycle_blobs == nullptr ||
        impl_->operational_intent_blobs == nullptr ||
        impl_->v5_root_observation_serial == UINT64_MAX) {
        clearPersistentState(state);
        return false;
    }
    uint8_t *const workspace = scratch_lease.data();
    const size_t workspace_capacity = scratch_lease.capacity();
    ScopedWorkspaceWipe wipe{workspace, workspace_capacity};

    const uint64_t expected_authority_generation =
        impl_->authority_metadata.record_generation;
    uint8_t expected_authority_sha[kV5DigestBytes] = {};
    memcpy(expected_authority_sha,
           impl_->authority_metadata.image_sha256,
           sizeof(expected_authority_sha));
    MigrationAuthorityStatus authority_status =
        impl_->authority_store.load(
            *impl_->authority_blobs, *impl_->authority_journal,
            workspace, workspace_capacity, impl_->authority,
            impl_->authority_metadata);
    const bool same_authority =
        authority_status == MigrationAuthorityStatus::Ok &&
        impl_->authority.phase == MigrationPhase::CutoverArmed &&
        impl_->authority_metadata.record_generation ==
            expected_authority_generation &&
        CryptoProvider::constantTimeEqual(
            impl_->authority_metadata.image_sha256,
            expected_authority_sha, sizeof(expected_authority_sha));
    CryptoProvider::secureZero(
        expected_authority_sha, sizeof(expected_authority_sha));
    if (!same_authority) {
        clearPersistentState(state);
        impl_->platform_status = PlatformMigrationStatus::AuthorityFailure;
        return false;
    }

    const MigrationLifecycleStatus lifecycle_status = impl_->lifecycle.load(
        *impl_->lifecycle_blobs, impl_->authority.board_id);
    if (lifecycle_status != MigrationLifecycleStatus::Ok ||
        impl_->lifecycle.state() !=
            MigrationLifecycleState::LegacyForbidden ||
        !impl_->lifecycle.bindAuthorityStorage(
            *impl_->authority_blobs, *impl_->authority_journal,
            workspace, workspace_capacity)) {
        clearPersistentState(state);
        impl_->platform_status = PlatformMigrationStatus::LifecycleFailure;
        return false;
    }
    ScopedLifecycleBinding lifecycle_binding{&impl_->lifecycle};
    MigrationLifecycleAttestation lifecycle_attestation;
    if (impl_->authority_store.issueLifecycleAttestation(
            impl_->lifecycle, lifecycle_attestation) !=
            MigrationAuthorityStatus::Ok) {
        clearPersistentState(state);
        impl_->platform_status = PlatformMigrationStatus::LifecycleFailure;
        return false;
    }

    const V5CapsuleStatus capsule_status =
        impl_->capsule_store.loadReferenced(
            *impl_->capsule_blobs, impl_->authority.capsule,
            workspace, workspace_capacity, state,
            impl_->capsule_metadata);
    const MigrationAuthorityStatus root_status =
        capsule_status == V5CapsuleStatus::Ok
        ? validatePhase2V5MaintenanceRoot(
            impl_->authority, impl_->lifecycle.state(),
            impl_->capsule_metadata, impl_->authority.capsule.slot, state)
        : MigrationAuthorityStatus::CapsuleMismatch;
    const bool exact_phase2_root =
        root_status == MigrationAuthorityStatus::Ok &&
        platformMigrationRescueImageMatches(impl_->authority.rescue);
    if (!exact_phase2_root) {
        clearPersistentState(state);
        impl_->platform_status = capsule_status ==
                V5CapsuleStatus::ResourceLimit
            ? PlatformMigrationStatus::ResourceLimit
            : PlatformMigrationStatus::CapsuleFailure;
        return false;
    }

    const MigrationOperationalIntentStatus intent_status =
        impl_->operational_intent_store.loadForAuthority(
            *impl_->operational_intent_blobs,
            impl_->authority.board_id, impl_->authority.board_epoch,
            impl_->authority, impl_->authority_metadata,
            impl_->operational_intent_evidence);
    if (intent_status != MigrationOperationalIntentStatus::Ok) {
        clearPersistentState(state);
        impl_->platform_status =
            PlatformMigrationStatus::OperationalIntentFailure;
        return false;
    }

    ++impl_->v5_root_observation_serial;
    output.valid_ = true;
    output.consumed_ = false;
    output.issuer_ = this;
    output.issuer_serial_ = impl_->v5_root_observation_serial;
    output.phase_ = impl_->authority.phase;
    output.lifecycle_state_ = impl_->lifecycle.state();
    output.authority_record_generation_ =
        impl_->authority_metadata.record_generation;
    memcpy(output.authority_image_sha256_,
           impl_->authority_metadata.image_sha256,
           sizeof(output.authority_image_sha256_));
    memcpy(output.board_id_, impl_->authority.board_id,
           sizeof(output.board_id_));
    output.board_epoch_ = impl_->authority.board_epoch;
    output.capsule_ = impl_->authority.capsule;
    output.protected_state_generation_ =
        impl_->capsule_metadata.payload_storage_generation;
    memcpy(output.protected_state_digest_,
           impl_->capsule_metadata.payload_sha256,
           sizeof(output.protected_state_digest_));
    impl_->v5_root_observation_outstanding = true;
    return true;
}

bool ProductionMigrationBootGuard::consumeV5ProtectedRootObservation(
    V5ProtectedRootObservation &observation
) {
    if (impl_ == nullptr || !observation.valid_ || observation.consumed_ ||
        observation.issuer_ != this ||
        !impl_->v5_root_observation_outstanding ||
        observation.issuer_serial_ != impl_->v5_root_observation_serial ||
        !impl_->maintenance_ready || !impl_->rescue_service_ready ||
        impl_->quarantined ||
        impl_->boot_policy.mode != MigrationBootMode::V5Maintenance ||
        observation.phase_ != MigrationPhase::CutoverArmed ||
        observation.lifecycle_state_ !=
            MigrationLifecycleState::LegacyForbidden ||
        observation.authority_record_generation_ !=
            impl_->authority_metadata.record_generation ||
        observation.board_epoch_ != impl_->authority.board_epoch ||
        observation.protected_state_generation_ !=
            impl_->capsule_metadata.payload_storage_generation ||
        memcmp(observation.board_id_, impl_->authority.board_id,
               sizeof(observation.board_id_)) != 0 ||
        !CryptoProvider::constantTimeEqual(
            observation.authority_image_sha256_,
            impl_->authority_metadata.image_sha256,
            sizeof(observation.authority_image_sha256_)) ||
        observation.capsule_.slot != impl_->authority.capsule.slot ||
        observation.capsule_.capsule_generation !=
            impl_->authority.capsule.capsule_generation ||
        observation.capsule_.payload_storage_generation !=
            impl_->authority.capsule.payload_storage_generation ||
        observation.capsule_.encoded_length !=
            impl_->authority.capsule.encoded_length ||
        !v5ActivationIdEqual(
            observation.capsule_.activation_id,
            impl_->authority.capsule.activation_id) ||
        !CryptoProvider::constantTimeEqual(
            observation.capsule_.image_sha256,
            impl_->authority.capsule.image_sha256,
            sizeof(observation.capsule_.image_sha256)) ||
        !CryptoProvider::constantTimeEqual(
            observation.protected_state_digest_,
            impl_->capsule_metadata.payload_sha256,
            sizeof(observation.protected_state_digest_))) {
        if (impl_ != nullptr) {
            impl_->v5_root_observation_outstanding = false;
        }
        observation.clear();
        return false;
    }
    observation.consumed_ = true;
    impl_->v5_root_observation_outstanding = false;
    return true;
}

bool ProductionMigrationBootGuard::startRescueMaintenanceService(
    PersistentState &state,
    const HardwareSecurityStatus &hardware,
    const OtaBootObservation &boot_observation,
    ProductionOtaBootGuard &ota_boot_guard,
    WifiProvisioningRecovery &wifi,
    AtomicPersistentStore::ScratchLease &&scratch_lease,
    RescueMaintenanceServiceStartSink &service,
    uint64_t now_ms
) {
    AtomicPersistentStore::ScratchLease owned_scratch(
        std::move(scratch_lease));
    if (impl_ != nullptr &&
        (impl_->service_start_working_set.busy() ||
         impl_->rescue_service_started ||
         impl_->ota_observation_workspace_owner != nullptr)) {
        return false;
    }
    if (impl_ == nullptr || !owned_scratch.valid() ||
        !impl_->service_start_working_set.ready() ||
        impl_->service_start_working_set.busy() ||
        !impl_->install_working_set.ready() ||
        impl_->install_working_set.busy() ||
        !rescueServiceReady() || impl_->capsule_blobs == nullptr ||
        impl_->authority_blobs == nullptr ||
        impl_->authority_journal == nullptr ||
        impl_->lifecycle_blobs == nullptr ||
        impl_->operational_intent_blobs == nullptr ||
        !wifi.storedStaOnly() || !wifi.connected() ||
        wifi.provisioningActive()) {
        if (impl_ != nullptr) {
            impl_->rescue_service_ready = false;
            impl_->platform_status = PlatformMigrationStatus::EvidenceFailure;
        }
        return false;
    }
    Role2RescueServiceStartWorkingSetOwner::Lease working =
        impl_->service_start_working_set.tryAcquire();
    if (!working.valid()) {
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::ResourceLimit;
        return false;
    }
    uint8_t *const workspace = owned_scratch.data();
    const size_t workspace_capacity = owned_scratch.capacity();
    if (workspace == nullptr ||
        workspace_capacity < kV5CapsuleMaximumBytes) {
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::ResourceLimit;
        return false;
    }
    ScopedWorkspaceWipe wipe{workspace, workspace_capacity};

    // The post-auth observation must reuse the exact process-lifetime image
    // workspace already owned by the boot guard. Probe the concrete same
    // instance now, after the setup observation released its borrow and before
    // the service can publish a listener. The probe exposes no raw buffer and
    // endScratchSession() scrubs/releases the exclusive borrow on every path.
    if (!ota_boot_guard.healthy() || !ota_boot_guard.maintenanceReady()) {
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::EvidenceFailure;
        return false;
    }
    EspOtaCoordinatorPlatform &observation_workspace_probe =
        working->observation_workspace_probe;
    if (!ota_boot_guard.prepareFreshMaintenanceObservationPlatform(
            observation_workspace_probe)) {
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::ResourceLimit;
        return false;
    }
    observation_workspace_probe.endScratchSession();
    impl_->ota_observation_workspace_owner = &ota_boot_guard;
    struct ScopedObservationWorkspaceOwnerBinding {
        ProductionMigrationBootGuard::Impl *impl;
        bool retained;
        ~ScopedObservationWorkspaceOwnerBinding() {
            if (!retained && impl != nullptr) {
                impl->ota_observation_workspace_owner = nullptr;
            }
        }
    } observation_owner_binding{impl_, false};

    // Re-observe every persistent root after Wi-Fi association.  No value
    // retained from setup alone can authorize listener creation.
    MigrationAuthorityStatus authority_status =
        impl_->authority_store.load(
            *impl_->authority_blobs, *impl_->authority_journal,
            workspace, workspace_capacity, impl_->authority,
            impl_->authority_metadata);
    if (authority_status != MigrationAuthorityStatus::Ok ||
        impl_->authority.phase != MigrationPhase::CutoverArmed) {
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::AuthorityFailure;
        return false;
    }
    const MigrationOperationalIntentStatus intent_status =
        impl_->operational_intent_store.loadForAuthority(
            *impl_->operational_intent_blobs,
            state.provisioning.board_id.bytes, state.board_epoch,
            impl_->authority, impl_->authority_metadata,
            impl_->operational_intent_evidence);
    if (intent_status != MigrationOperationalIntentStatus::Ok) {
        impl_->rescue_service_ready = false;
        impl_->platform_status =
            PlatformMigrationStatus::OperationalIntentFailure;
        return false;
    }
    MigrationLifecycleStatus lifecycle_status = impl_->lifecycle.load(
        *impl_->lifecycle_blobs, state.provisioning.board_id.bytes);
    if (lifecycle_status != MigrationLifecycleStatus::Ok ||
        impl_->lifecycle.state() !=
            MigrationLifecycleState::LegacyForbidden ||
        !impl_->lifecycle.bindAuthorityStorage(
            *impl_->authority_blobs, *impl_->authority_journal,
            workspace, workspace_capacity)) {
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::LifecycleFailure;
        return false;
    }
    ScopedLifecycleBinding lifecycle_binding{&impl_->lifecycle};

    const V5CapsuleStatus capsule_status =
        impl_->capsule_store.loadReferenced(
            *impl_->capsule_blobs, impl_->authority.capsule,
            workspace, workspace_capacity, state,
            impl_->capsule_metadata);
    if (capsule_status != V5CapsuleStatus::Ok) {
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::CapsuleFailure;
        return false;
    }
    if (!impl_->rescue_pre_tls_evidence.begin(
            impl_->authority, impl_->operational_intent_evidence.record_,
            state, hardware, boot_observation, true, 0)) {
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::EvidenceFailure;
        return false;
    }
    MigrationLifecycleAttestation &lifecycle_attestation =
        working->lifecycle_attestation;
    authority_status = impl_->authority_store.issueLifecycleAttestation(
        impl_->lifecycle, lifecycle_attestation);
    V5LoadedCapsuleEvidence &capsule_evidence = working->capsule_evidence;
    if (authority_status == MigrationAuthorityStatus::Ok) {
        const V5CapsuleStatus evidence_status =
            impl_->capsule_store.issueLoadedEvidence(
                *impl_->capsule_blobs, workspace, workspace_capacity,
                capsule_evidence);
        if (evidence_status != V5CapsuleStatus::Ok) {
            authority_status = evidence_status == V5CapsuleStatus::ResourceLimit
                ? MigrationAuthorityStatus::ResourceLimit
                : MigrationAuthorityStatus::CapsuleMismatch;
        }
    }
    MigrationRuntimeEvidence &runtime_evidence = working->runtime_evidence;
    if (authority_status == MigrationAuthorityStatus::Ok) {
        authority_status = impl_->authority_store.verifyRuntimeEvidence(
            impl_->rescue_pre_tls_evidence, capsule_evidence,
            workspace, workspace_capacity, runtime_evidence);
    }
    RescueOtaSessionBinding &binding = working->binding;
    RescueOtaSessionAdmission &admission = working->admission;
    if (authority_status == MigrationAuthorityStatus::Ok) {
        authority_status =
            impl_->authority_store.issueRescueOtaPreTlsSessionAdmission(
                runtime_evidence, lifecycle_attestation,
                workspace, workspace_capacity, binding, admission);
    }
    RescueOtaRuntimeObservation &pre_tls_runtime =
        working->runtime_observation;
    if (authority_status == MigrationAuthorityStatus::Ok &&
        !impl_->rescue_pre_tls_evidence.runtimeObservation(
            pre_tls_runtime)) {
        authority_status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    const uint64_t pre_tls_observation_sequence =
        impl_->rescue_pre_tls_evidence.observationSequence();
    const uint64_t pre_tls_hardware_sequence =
        impl_->rescue_pre_tls_evidence.hardwareObservationSequence();
    impl_->rescue_pre_tls_evidence.clear();
    CryptoProvider::secureZero(workspace, workspace_capacity);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        CryptoProvider::secureZero(&binding, sizeof(binding));
        CryptoProvider::secureZero(&pre_tls_runtime,
                                   sizeof(pre_tls_runtime));
        impl_->rescue_service_ready = false;
        impl_->platform_status = authority_status ==
                MigrationAuthorityStatus::ResourceLimit
            ? PlatformMigrationStatus::ResourceLimit
            : PlatformMigrationStatus::EvidenceFailure;
        return false;
    }

    // The role-2 owner takes exclusive lifetime here. The buffer is already
    // zero before transfer; prevent the setup-frame scope guard from wiping
    // it again after the asynchronous owner has started using it.
    impl_->rescue_binding = binding;
    impl_->rescue_hardware = hardware;
    impl_->rescue_boot_observation = boot_observation;
    impl_->post_auth_observation_sequence =
        pre_tls_observation_sequence;
    impl_->post_auth_hardware_sequence = pre_tls_hardware_sequence;
    impl_->rescue_service_started = true;
    impl_->authenticated_install_started = false;
    wipe.release();
    const bool started = service.consumeAdmissionAndStart(
        admission, binding, pre_tls_runtime, state.provisioning,
        std::move(owned_scratch), *this, now_ms);
    CryptoProvider::secureZero(&binding, sizeof(binding));
    CryptoProvider::secureZero(&pre_tls_runtime,
                               sizeof(pre_tls_runtime));
    if (!started) {
        abortAuthenticatedInstall();
        impl_->rescue_service_ready = false;
        impl_->platform_status = PlatformMigrationStatus::EvidenceFailure;
        return false;
    }
    observation_owner_binding.retained = true;
    return true;
}

bool ProductionMigrationBootGuard::readyForAuthenticatedInstall() const {
    return impl_ != nullptr && impl_->rescue_service_started &&
        !impl_->authenticated_install_started &&
        impl_->install_working_set.ready() &&
        !impl_->install_working_set.busy() &&
        impl_->ota_observation_workspace_owner != nullptr &&
        impl_->ota_observation_workspace_owner->healthy() &&
        impl_->ota_observation_workspace_owner->maintenanceReady() &&
        impl_->maintenance_ready && impl_->rescue_service_ready &&
        !impl_->quarantined && impl_->transient_state_slot != nullptr &&
        impl_->legacy_store != nullptr && impl_->legacy_blobs != nullptr &&
        impl_->ota_journal_store != nullptr &&
        impl_->ota_journal_blobs != nullptr &&
        impl_->capsule_blobs != nullptr &&
        impl_->authority_blobs != nullptr &&
        impl_->authority_journal != nullptr &&
        impl_->lifecycle_blobs != nullptr &&
        impl_->operational_intent_blobs != nullptr;
}

RescueOtaSessionStatus
ProductionMigrationBootGuard::beginAuthenticatedInstall(
    ProductionRescueOtaCoordinator &coordinator,
    uint64_t client_id,
    RescueOtaManifestAuthorization &authorization,
    const RescueTransportAuthenticatedInstallContext &transport_context,
    RescueAuthenticatedRuntimeObservationSink &runtime_observation_sink,
    AtomicPersistentStore::ScratchLease &scratch_lease,
    uint64_t now_ms
) {
    // Recursive callbacks must not abort or scrub the outer authenticated
    // handoff. They observe Busy and cannot obtain a second typed lease.
    if (impl_ != nullptr && impl_->install_working_set.busy()) {
        return RescueOtaSessionStatus::Busy;
    }
    struct ScopedManifestAuthorizationInvalidation {
        RescueOtaManifestAuthorization &authorization;
        ~ScopedManifestAuthorizationInvalidation() {
            authorization.invalidate();
        }
    } authorization_invalidation{authorization};
    if (!readyForAuthenticatedInstall() || client_id == 0 ||
        transport_context.client_id != client_id ||
        !scratch_lease.valid() || scratch_lease.data() == nullptr ||
        scratch_lease.capacity() < kV5CapsuleMaximumBytes ||
        !impl_->legacy_store->ownsScratchLease(scratch_lease) ||
        impl_->install_working_set.overlaps(
            scratch_lease.data(), scratch_lease.capacity()) ||
        impl_->post_auth_observation_sequence == UINT64_MAX ||
        impl_->post_auth_hardware_sequence == UINT64_MAX) {
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    Role2AuthenticatedInstallWorkingSetOwner::Lease working =
        impl_->install_working_set.tryAcquire();
    if (!working.valid()) {
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::ResourceLimit;
    }
    V5ProtectedRootObservation &protected_root = working->protected_root;
    if (!issueV5ProtectedRootObservation(
            *impl_->transient_state_slot, scratch_lease,
            protected_root)) {
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    impl_->authenticated_install_started = true;
    uint8_t *const workspace = scratch_lease.data();
    const size_t workspace_capacity = scratch_lease.capacity();
    ScopedWorkspaceWipe wipe{workspace, workspace_capacity};
    struct ScopedTransientState {
        PersistentState *state;
        ProductionRescueOperationalInstallEvidenceVerifier *verifier;
        ~ScopedTransientState() {
            if (verifier != nullptr) verifier->clear();
            if (state != nullptr) clearPersistentState(*state);
        }
    } transient_cleanup{
        impl_->transient_state_slot, &impl_->rescue_operational_evidence};

    initializeOtaJournalNone(impl_->ota_journal);
    OtaJournalRecord &fresh_journal = impl_->ota_journal;
    const OtaJournalStatus journal_status =
        impl_->ota_journal_store->load(
            *impl_->ota_journal_blobs, fresh_journal);
    if (journal_status != OtaJournalStatus::Ok ||
        impl_->ota_journal_store->recoveredFromCorruptPeer()) {
        CryptoProvider::secureZero(&fresh_journal,
                                   sizeof(fresh_journal));
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    const bool target_write_retry =
        fresh_journal.phase == OtaJournalPhase::TargetWriteIntent;

    EspOtaCoordinatorPlatform &observation_platform =
        working->observation_platform;
    ProductionOtaBootGuard *const observation_workspace_owner =
        impl_->ota_observation_workspace_owner;
    // Consume the one-shot same-instance binding before attempting the borrow.
    // Recursive callbacks can no longer reuse it, and every failure tears down
    // the service authorization through abortAuthenticatedInstall().
    impl_->ota_observation_workspace_owner = nullptr;
    if (observation_workspace_owner == nullptr ||
        !observation_workspace_owner->healthy() ||
        !observation_workspace_owner->maintenanceReady()) {
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    if (!observation_workspace_owner->
            prepareFreshMaintenanceObservationPlatform(
                observation_platform)) {
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::ResourceLimit;
    }
    struct ScopedFreshObservationWorkspaceBorrow {
        EspOtaCoordinatorPlatform &platform;
        ~ScopedFreshObservationWorkspaceBorrow() {
            platform.endScratchSession();
        }
    } observation_workspace_borrow{observation_platform};
    OtaBootObservation &fresh_observation = working->fresh_observation;
    const bool platform_ready = observation_platform.beginV5Maintenance(
        *impl_->transient_state_slot, protected_root, scratch_lease);
    bool observed = platform_ready && observation_platform.buildObservation(
        fresh_journal, OtaJournalQuality::Clean, OtaLocalHealth::Passed,
        fresh_observation);
    fresh_observation.current_boot_session_nonce =
        impl_->rescue_binding.boot_session_nonce;
    const bool boot_exact = observed &&
        fresh_observation.status == OtaObservationStatus::Complete &&
        fresh_observation.running_partition.slot ==
            impl_->rescue_boot_observation.running_partition.slot &&
        fresh_observation.running_partition.address ==
            impl_->rescue_boot_observation.running_partition.address &&
        fresh_observation.running_partition.size ==
            impl_->rescue_boot_observation.running_partition.size &&
        fresh_observation.boot_partition.slot ==
            fresh_observation.running_partition.slot &&
        fresh_observation.boot_partition.address ==
            fresh_observation.running_partition.address &&
        fresh_observation.boot_partition.size ==
            fresh_observation.running_partition.size &&
        fresh_observation.hardware_secure_floor ==
            impl_->rescue_boot_observation.hardware_secure_floor &&
        fresh_observation.current_boot_session_nonce != 0;
    if (!boot_exact) {
        CryptoProvider::secureZero(&fresh_journal,
                                   sizeof(fresh_journal));
        CryptoProvider::secureZero(&fresh_observation,
                                   sizeof(fresh_observation));
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    ++impl_->post_auth_observation_sequence;
    ++impl_->post_auth_hardware_sequence;

    OtaTerminalReceipt &maintenance_receipt = working->maintenance_receipt;
    VerifiedOtaTerminalReceipt &verified_receipt = working->verified_receipt;
    // A durable TargetWriteIntent is non-terminal. It cannot mint a synthetic
    // OtaTerminalReceipt or pass through the generic durable-acceptance path;
    // the authority's typed resume API validates it later against the fresh
    // authenticated admission and exact rebuilt transaction.
    OtaJournalStatus receipt_status = OtaJournalStatus::Ok;
    if (!target_write_retry) {
        const bool receipt_made = makeOtaTerminalReceipt(
            fresh_journal, fresh_observation, maintenance_receipt);
        receipt_status = receipt_made
            ? impl_->ota_journal_store->makeVerifiedTerminalReceipt(
                  *impl_->ota_journal_blobs, fresh_journal,
                  fresh_observation, impl_->post_auth_observation_sequence,
                  verified_receipt)
            : OtaJournalStatus::ReceiptProofMismatch;
    }
    if (receipt_status != OtaJournalStatus::Ok) {
        CryptoProvider::secureZero(&fresh_journal,
                                   sizeof(fresh_journal));
        CryptoProvider::secureZero(&fresh_observation,
                                   sizeof(fresh_observation));
        CryptoProvider::secureZero(&maintenance_receipt,
                                   sizeof(maintenance_receipt));
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }

    const uint64_t pre_tls_generation =
        impl_->authority_metadata.record_generation;
    uint8_t *const pre_tls_authority_sha =
        working->pre_tls_authority_sha;
    memcpy(pre_tls_authority_sha, impl_->authority_metadata.image_sha256,
           kV5DigestBytes);
    MigrationAuthorityStatus authority_status =
        impl_->authority_store.load(
            *impl_->authority_blobs, *impl_->authority_journal,
            workspace, workspace_capacity, impl_->authority,
            impl_->authority_metadata);
    const bool same_authority =
        authority_status == MigrationAuthorityStatus::Ok &&
        impl_->authority.phase == MigrationPhase::CutoverArmed &&
        impl_->authority_metadata.record_generation ==
            pre_tls_generation &&
        CryptoProvider::constantTimeEqual(
            impl_->authority_metadata.image_sha256,
            pre_tls_authority_sha, kV5DigestBytes);
    CryptoProvider::secureZero(pre_tls_authority_sha,
                               kV5DigestBytes);
    if (!same_authority) {
        CryptoProvider::secureZero(&fresh_journal,
                                   sizeof(fresh_journal));
        CryptoProvider::secureZero(&fresh_observation,
                                   sizeof(fresh_observation));
        CryptoProvider::secureZero(&maintenance_receipt,
                                   sizeof(maintenance_receipt));
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }

    const MigrationOperationalIntentStatus intent_status =
        impl_->operational_intent_store.loadForAuthority(
            *impl_->operational_intent_blobs,
            impl_->transient_state_slot->provisioning.board_id.bytes,
            impl_->transient_state_slot->board_epoch,
            impl_->authority, impl_->authority_metadata,
            impl_->operational_intent_evidence);
    MigrationLifecycleStatus lifecycle_status = impl_->lifecycle.load(
        *impl_->lifecycle_blobs,
        impl_->transient_state_slot->provisioning.board_id.bytes);
    if (intent_status != MigrationOperationalIntentStatus::Ok ||
        lifecycle_status != MigrationLifecycleStatus::Ok ||
        impl_->lifecycle.state() !=
            MigrationLifecycleState::LegacyForbidden ||
        !impl_->lifecycle.bindAuthorityStorage(
            *impl_->authority_blobs, *impl_->authority_journal,
            workspace, workspace_capacity)) {
        CryptoProvider::secureZero(&fresh_journal,
                                   sizeof(fresh_journal));
        CryptoProvider::secureZero(&fresh_observation,
                                   sizeof(fresh_observation));
        CryptoProvider::secureZero(&maintenance_receipt,
                                   sizeof(maintenance_receipt));
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    ScopedLifecycleBinding lifecycle_binding{&impl_->lifecycle};

    const V5CapsuleStatus capsule_status =
        impl_->capsule_store.loadReferenced(
            *impl_->capsule_blobs, impl_->authority.capsule,
            workspace, workspace_capacity, *impl_->transient_state_slot,
            impl_->capsule_metadata);
    V5LoadedCapsuleEvidence &acceptance_capsule =
        working->acceptance_capsule;
    if (capsule_status == V5CapsuleStatus::Ok && !target_write_retry) {
        const V5CapsuleStatus evidence_status =
            impl_->capsule_store.issueLoadedEvidence(
                *impl_->capsule_blobs, workspace, workspace_capacity,
                acceptance_capsule);
        if (evidence_status != V5CapsuleStatus::Ok) {
            authority_status = MigrationAuthorityStatus::CapsuleMismatch;
        }
    } else if (capsule_status != V5CapsuleStatus::Ok) {
        authority_status = MigrationAuthorityStatus::CapsuleMismatch;
    }

    OtaDurableAuthorityAcceptance &acceptance = working->acceptance;
    MigrationAuthorityMetadata &accepted_metadata =
        working->accepted_metadata;
    bool idempotent_acceptance = target_write_retry &&
        authority_status == MigrationAuthorityStatus::Ok;
    if (!target_write_retry) {
        const MigrationReceiptKind receipt_kind =
            maintenance_receipt.phase == OtaJournalPhase::RescueMaintenance
                ? MigrationReceiptKind::Maintenance
                : (maintenance_receipt.phase ==
                           OtaJournalPhase::RescueRecoveryMaintenance ||
                       maintenance_receipt.phase ==
                           OtaJournalPhase::RescueReturnRecoveryMaintenance)
                    ? MigrationReceiptKind::Recovery
                    : MigrationReceiptKind::Primary;
        if (authority_status == MigrationAuthorityStatus::Ok &&
            receipt_kind != MigrationReceiptKind::Primary) {
            authority_status =
                impl_->authority_store.issueOtaDurableAuthorityAcceptance(
                    *impl_->authority_blobs, *impl_->authority_journal,
                    receipt_kind,
                    OtaAuthorityAcceptancePurpose::BeginRescueToOperational,
                    verified_receipt, &acceptance_capsule,
                    nullptr, 0, workspace, workspace_capacity,
                    accepted_metadata, acceptance);
        } else if (authority_status == MigrationAuthorityStatus::Ok) {
            authority_status = MigrationAuthorityStatus::EvidenceMismatch;
        }
        idempotent_acceptance =
            authority_status == MigrationAuthorityStatus::Ok &&
            accepted_metadata.record_generation == pre_tls_generation &&
            CryptoProvider::constantTimeEqual(
                accepted_metadata.image_sha256,
                impl_->authority_metadata.image_sha256,
                sizeof(accepted_metadata.image_sha256));
    }
    if (!idempotent_acceptance) {
        CryptoProvider::secureZero(&fresh_journal,
                                   sizeof(fresh_journal));
        CryptoProvider::secureZero(&fresh_observation,
                                   sizeof(fresh_observation));
        CryptoProvider::secureZero(&maintenance_receipt,
                                   sizeof(maintenance_receipt));
        CryptoProvider::secureZero(&accepted_metadata,
                                   sizeof(accepted_metadata));
        abortAuthenticatedInstall();
        return RescueOtaSessionStatus::AdmissionRejected;
    }

    MigrationLifecycleAttestation &lifecycle_attestation =
        working->lifecycle_attestation;
    authority_status = impl_->authority_store.issueLifecycleAttestation(
        impl_->lifecycle, lifecycle_attestation);
    V5LoadedCapsuleEvidence &runtime_capsule = working->runtime_capsule;
    if (authority_status == MigrationAuthorityStatus::Ok) {
        const V5CapsuleStatus evidence_status =
            impl_->capsule_store.issueLoadedEvidence(
                *impl_->capsule_blobs, workspace, workspace_capacity,
                runtime_capsule);
        if (evidence_status != V5CapsuleStatus::Ok) {
            authority_status = MigrationAuthorityStatus::CapsuleMismatch;
        }
    }
    if (authority_status == MigrationAuthorityStatus::Ok &&
        !impl_->rescue_operational_evidence.begin(
            impl_->authority,
            impl_->operational_intent_evidence.record_,
            impl_->rescue_binding, transport_context,
            impl_->rescue_hardware, fresh_observation,
            impl_->post_auth_observation_sequence,
            impl_->post_auth_hardware_sequence)) {
        authority_status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    MigrationRuntimeEvidence &runtime_evidence = working->runtime_evidence;
    if (authority_status == MigrationAuthorityStatus::Ok) {
        authority_status = impl_->authority_store.verifyRuntimeEvidence(
            impl_->rescue_operational_evidence, runtime_capsule,
            workspace, workspace_capacity, runtime_evidence);
    }
    MigrationOperationalInstallPermit &install_permit =
        working->install_permit;
    if (authority_status == MigrationAuthorityStatus::Ok) {
        authority_status = impl_->authority_store.issueOperationalInstallPermit(
            runtime_evidence, lifecycle_attestation, install_permit);
    }
    MigrationRescueOtaSessionAdmission &install_admission =
        working->install_admission;
    if (authority_status == MigrationAuthorityStatus::Ok) {
        authority_status = impl_->authority_store.consumeOperationalInstallPermit(
            install_permit, workspace, workspace_capacity,
            install_admission);
    }

    RescueOtaRuntimeObservation &install_runtime = working->install_runtime;
    if (authority_status == MigrationAuthorityStatus::Ok &&
        (!impl_->rescue_operational_evidence.runtimeObservation(
             install_runtime) ||
         !runtime_observation_sink.replaceForAuthenticatedInstall(
             install_runtime))) {
        authority_status = MigrationAuthorityStatus::EvidenceMismatch;
    }
    CryptoProvider::secureZero(&install_runtime,
                               sizeof(install_runtime));

    RescueOtaSessionStatus result = RescueOtaSessionStatus::AdmissionRejected;
    if (authority_status == MigrationAuthorityStatus::Ok) {
        if (target_write_retry) {
            result = coordinator.resumeTargetWriteInstall(
                client_id, authorization, install_admission,
                impl_->authority_store,
                *impl_->ota_journal_store, *impl_->ota_journal_blobs,
                fresh_journal, workspace, workspace_capacity, now_ms);
        } else {
            result = coordinator.beginInstall(
                client_id, authorization, install_admission,
                impl_->authority_store,
                *impl_->ota_journal_store, *impl_->ota_journal_blobs,
                fresh_journal, maintenance_receipt, acceptance,
                workspace, workspace_capacity, now_ms);
        }
    }
    CryptoProvider::secureZero(&fresh_observation,
                               sizeof(fresh_observation));
    CryptoProvider::secureZero(&maintenance_receipt,
                               sizeof(maintenance_receipt));
    CryptoProvider::secureZero(&accepted_metadata,
                               sizeof(accepted_metadata));
    if (result != RescueOtaSessionStatus::Ok) {
        initializeOtaJournalNone(impl_->ota_journal);
        abortAuthenticatedInstall();
    }
    return result;
}

void ProductionMigrationBootGuard::abortAuthenticatedInstall() {
    if (impl_ == nullptr) return;
    impl_->rescue_operational_evidence.clear();
    impl_->v5_root_observation_outstanding = false;
    impl_->authenticated_install_started = false;
    impl_->rescue_service_started = false;
    impl_->rescue_service_ready = false;
    impl_->ota_observation_workspace_owner = nullptr;
    CryptoProvider::secureZero(&impl_->rescue_binding,
                               sizeof(impl_->rescue_binding));
    CryptoProvider::secureZero(&impl_->rescue_hardware,
                               sizeof(impl_->rescue_hardware));
    CryptoProvider::secureZero(&impl_->rescue_boot_observation,
                               sizeof(impl_->rescue_boot_observation));
}

bool ProductionMigrationBootGuard::quarantined() const {
    return impl_ == nullptr || impl_->quarantined;
}

bool ProductionMigrationBootGuard::featureActivationAllowed() const {
    // Deliberately false in the compatibility runtime even if a valid ACTIVE
    // root was observed. The executable cannot safely consume/write v5 yet.
    return false;
}

} // namespace production
} // namespace rangelink

#endif
#if defined(RANGELINK_NATIVE_TESTING) && !defined(ARDUINO_ARCH_ESP32)

#include <new>
#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr size_t kProductionMigrationBootGuardOwnedBytes = 14808U;
constexpr size_t kRole2AuthenticatedInstallWorkingSetBytes = 5472U;
constexpr size_t kRole2RescueServiceStartWorkingSetBytes = 2368U;
static_assert(
    __atomic_always_lock_free(sizeof(uint32_t), nullptr),
    "migration guard release requires native lock-free 32-bit atomics");

ProductionMigrationBootGuardAllocationTestSnapshot
    g_migration_boot_guard_allocation_testing = {};
size_t g_migration_boot_guard_failure_attempt = 0;

void *allocateMigrationBootGuardStorage(size_t bytes, size_t alignment) {
    ++g_migration_boot_guard_allocation_testing.allocation_attempts;
    g_migration_boot_guard_allocation_testing.last_allocation_size = bytes;
    g_migration_boot_guard_allocation_testing.last_allocation_alignment =
        alignment;
    if (g_migration_boot_guard_failure_attempt != 0U &&
        g_migration_boot_guard_allocation_testing.allocation_attempts ==
            g_migration_boot_guard_failure_attempt) {
        return nullptr;
    }
    if (bytes == 0U || alignment == 0U ||
        (alignment & (alignment - 1U)) != 0U) {
        return nullptr;
    }
    void *const storage = ::operator new(bytes, std::nothrow);
    if (storage == nullptr) return nullptr;
    if ((reinterpret_cast<uintptr_t>(storage) % alignment) != 0U) {
        CryptoProvider::secureZero(storage, bytes);
        ::operator delete(storage);
        return nullptr;
    }
    CryptoProvider::secureZero(storage, bytes);
    ProductionMigrationBootGuardAllocationTestSnapshot &snapshot =
        g_migration_boot_guard_allocation_testing;
    ++snapshot.successful_allocations;
    ++snapshot.live_allocations;
    snapshot.live_bytes += bytes;
    if (snapshot.live_bytes > snapshot.peak_live_bytes) {
        snapshot.peak_live_bytes = snapshot.live_bytes;
    }
    return storage;
}

void releaseMigrationBootGuardStorage(void *storage, size_t bytes) {
    if (storage == nullptr) return;
    CryptoProvider::secureZero(storage, bytes);
    const uint8_t *const scrubbed = static_cast<const uint8_t *>(storage);
    bool zeroized = true;
    for (size_t index = 0; index < bytes; ++index) {
        zeroized = zeroized && scrubbed[index] == 0U;
    }
    ProductionMigrationBootGuardAllocationTestSnapshot &snapshot =
        g_migration_boot_guard_allocation_testing;
    snapshot.last_release_zeroized = zeroized;
    snapshot.all_releases_zeroized =
        snapshot.all_releases_zeroized && zeroized;
    snapshot.last_release_size = bytes;
    ++snapshot.releases;
    if (snapshot.live_allocations != 0U) --snapshot.live_allocations;
    if (snapshot.live_bytes >= bytes) snapshot.live_bytes -= bytes;
    ::operator delete(storage);
}

struct NativeMigrationBootGuardReleaseFields {
    ProductionMigrationBootGuardReleaseFacts facts;
    void *service_start_working_set;
    void *authenticated_install_working_set;
    uint8_t secret_canary[64];

    NativeMigrationBootGuardReleaseFields()
        : facts{}, service_start_working_set(nullptr),
          authenticated_install_working_set(nullptr), secret_canary{} {
#if RANGELINK_OTA_IMAGE_ROLE == 2
        service_start_working_set = allocateMigrationBootGuardStorage(
            kRole2RescueServiceStartWorkingSetBytes, alignof(uint64_t));
        authenticated_install_working_set =
            allocateMigrationBootGuardStorage(
                kRole2AuthenticatedInstallWorkingSetBytes,
                alignof(uint64_t));
#endif
        memset(secret_canary, 0xA5, sizeof(secret_canary));
    }

    ~NativeMigrationBootGuardReleaseFields() {
        if (authenticated_install_working_set != nullptr) {
            releaseMigrationBootGuardStorage(
                authenticated_install_working_set,
                kRole2AuthenticatedInstallWorkingSetBytes);
            authenticated_install_working_set = nullptr;
        }
        if (service_start_working_set != nullptr) {
            releaseMigrationBootGuardStorage(
                service_start_working_set,
                kRole2RescueServiceStartWorkingSetBytes);
            service_start_working_set = nullptr;
        }
        // The outer allocation must scrub after, not rely on, its payload
        // destructor to clear secrets.
        memset(secret_canary, 0x5A, sizeof(secret_canary));
    }

    bool roleResourcesReady() const {
#if RANGELINK_OTA_IMAGE_ROLE == 2
        return service_start_working_set != nullptr &&
            authenticated_install_working_set != nullptr;
#else
        return service_start_working_set == nullptr &&
            authenticated_install_working_set == nullptr;
#endif
    }
};

} // namespace

struct ProductionMigrationBootGuard::Impl final
    : NativeMigrationBootGuardReleaseFields {
    uint8_t opaque_owner[
        kProductionMigrationBootGuardOwnedBytes -
        sizeof(NativeMigrationBootGuardReleaseFields)];

    Impl() : NativeMigrationBootGuardReleaseFields{}, opaque_owner{} {}
};

void productionMigrationBootGuardResetAllocationTesting() {
    g_migration_boot_guard_allocation_testing = {};
    g_migration_boot_guard_allocation_testing.all_releases_zeroized = true;
    g_migration_boot_guard_failure_attempt = 0;
}

void productionMigrationBootGuardSetAllocationFailureAttemptForTesting(
    size_t attempt
) {
    g_migration_boot_guard_failure_attempt = attempt;
}

ProductionMigrationBootGuardAllocationTestSnapshot
productionMigrationBootGuardAllocationSnapshotForTesting() {
    return g_migration_boot_guard_allocation_testing;
}

ProductionMigrationBootGuard::ProductionMigrationBootGuard()
    : impl_(nullptr), begin_state_(0), release_state_(0) {
    static_assert(sizeof(Impl) == kProductionMigrationBootGuardOwnedBytes,
                  "native migration guard must match production bytes");
}

ProductionMigrationBootGuard::~ProductionMigrationBootGuard() {
    Impl *const prior = impl_;
    impl_ = nullptr;
    __atomic_store_n(&release_state_, UINT32_C(2), __ATOMIC_RELEASE);
    if (prior == nullptr) return;
    prior->~Impl();
    releaseMigrationBootGuardStorage(prior, sizeof(Impl));
}

bool ProductionMigrationBootGuard::beginReleaseLifecycleForTesting(
    const ProductionMigrationBootGuardReleaseFacts &facts
) {
    if (__atomic_load_n(&release_state_, __ATOMIC_ACQUIRE) != 0U) {
        return false;
    }
    uint32_t expected_unstarted = 0;
    if (!__atomic_compare_exchange_n(
            &begin_state_, &expected_unstarted, UINT32_C(1), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (impl_ != nullptr) {
            impl_->facts.normal_ready = false;
            impl_->facts.maintenance_ready = false;
            impl_->facts.rescue_service_ready = false;
            impl_->facts.quarantined = true;
            impl_->facts.final_boot_decision_valid = false;
        }
        return false;
    }
    void *const storage = allocateMigrationBootGuardStorage(
        sizeof(Impl), alignof(Impl));
    if (storage == nullptr) return false;
    Impl *const candidate = new (storage) Impl();
    if (!candidate->roleResourcesReady()) {
        candidate->~Impl();
        releaseMigrationBootGuardStorage(candidate, sizeof(Impl));
        return false;
    }
    candidate->facts = facts;
    candidate->facts.implementation_available = true;
    memset(candidate->secret_canary, 0xA5,
           sizeof(candidate->secret_canary));
    impl_ = candidate;
    return true;
}

void ProductionMigrationBootGuard::clearReleaseBlockersForTesting() {
    if (impl_ == nullptr) return;
    impl_->facts.operation_active = false;
    impl_->facts.service_start_working_set_busy = false;
    impl_->facts.authenticated_install_working_set_busy = false;
}

ProductionMigrationBootGuardReleaseStatus
ProductionMigrationBootGuard::releaseAfterNormalRuntimeHandoff() {
    return releaseOwnedImplementation(false);
}

ProductionMigrationLegacyBootHandoffReceipt
ProductionMigrationBootGuard::releaseLegacyBootDecisionBeforeOta() {
#if RANGELINK_OTA_IMAGE_ROLE == 1
    const ProductionMigrationBootGuardReleaseStatus status =
        releaseOwnedImplementation(true);
#else
    const ProductionMigrationBootGuardReleaseStatus status =
        ProductionMigrationBootGuardReleaseStatus::InvalidState;
#endif
    return ProductionMigrationLegacyBootHandoffReceipt(
        status,
        status == ProductionMigrationBootGuardReleaseStatus::Released);
}

ProductionMigrationBootGuardReleaseStatus
ProductionMigrationBootGuard::releaseOwnedImplementation(
    bool reject_bootstrap_path
) {
    uint32_t expected_live = 0;
    if (!__atomic_compare_exchange_n(
            &release_state_, &expected_live, UINT32_C(1), false,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return expected_live == UINT32_C(2)
            ? ProductionMigrationBootGuardReleaseStatus::AlreadyReleased
            : ProductionMigrationBootGuardReleaseStatus::Busy;
    }
    struct ScopedReleaseClaim final {
        uint32_t &state;
        bool committed;
        ~ScopedReleaseClaim() {
            __atomic_store_n(
                &state, committed ? UINT32_C(2) : UINT32_C(0),
                __ATOMIC_RELEASE);
        }
    } claim{release_state_, false};

    Impl *const prior = impl_;
    ProductionMigrationBootGuardReleaseFacts facts = {};
    if (prior != nullptr) facts = prior->facts;
    facts.implementation_available = prior != nullptr;
    const ProductionMigrationBootGuardReleaseStatus decision =
        reject_bootstrap_path
        ? productionMigrationLegacyBootHandoffReleaseDecision(facts)
        : productionMigrationBootGuardReleaseDecision(facts);
    if (decision ==
            ProductionMigrationBootGuardReleaseStatus::AlreadyReleased) {
        claim.committed = true;
        return decision;
    }
    if (decision != ProductionMigrationBootGuardReleaseStatus::Released) {
        return decision;
    }
    impl_ = nullptr;
    prior->~Impl();
    releaseMigrationBootGuardStorage(prior, sizeof(Impl));
    claim.committed = true;
    return ProductionMigrationBootGuardReleaseStatus::Released;
}

PlatformMigrationStatus ProductionMigrationBootGuard::status() const {
    if (impl_ == nullptr) return PlatformMigrationStatus::ResourceLimit;
    if (impl_->facts.normal_ready && !impl_->facts.quarantined) {
        return PlatformMigrationStatus::LegacyAllowed;
    }
    if (impl_->facts.maintenance_ready && !impl_->facts.quarantined) {
        return PlatformMigrationStatus::MaintenanceOnly;
    }
    return impl_->facts.quarantined
        ? PlatformMigrationStatus::Quarantined
        : PlatformMigrationStatus::EvidenceFailure;
}

MigrationBootPolicy ProductionMigrationBootGuard::policy() const {
    if (healthy()) {
        return {MigrationBootMode::LegacyV4, true, false};
    }
    if (maintenanceReady()) {
        return {MigrationBootMode::V5Maintenance, false, false};
    }
    return {MigrationBootMode::Quarantined, false, false};
}

Phase2Role2ProtectedRoot ProductionMigrationBootGuard::protectedRoot() const {
    if (healthy()) return Phase2Role2ProtectedRoot::LegacyV4;
    if (maintenanceReady()) {
        return Phase2Role2ProtectedRoot::V5CapsuleReadOnly;
    }
    return Phase2Role2ProtectedRoot::Unavailable;
}

bool ProductionMigrationBootGuard::healthy() const {
    return impl_ != nullptr && impl_->facts.normal_ready &&
        !impl_->facts.quarantined;
}

bool ProductionMigrationBootGuard::maintenanceReady() const {
    return impl_ != nullptr && impl_->facts.maintenance_ready &&
        !impl_->facts.quarantined;
}

bool ProductionMigrationBootGuard::rescueServiceReady() const {
    return impl_ != nullptr && impl_->facts.maintenance_ready &&
        impl_->facts.rescue_service_ready && !impl_->facts.quarantined;
}

bool ProductionMigrationBootGuard::readyForAuthenticatedInstall() const {
    return impl_ != nullptr && impl_->facts.rescue_service_started &&
        !impl_->facts.authenticated_install_started &&
        !impl_->facts.service_start_working_set_busy &&
        !impl_->facts.authenticated_install_working_set_busy &&
        maintenanceReady() && rescueServiceReady();
}

bool ProductionMigrationBootGuard::quarantined() const {
    return impl_ == nullptr || impl_->facts.quarantined;
}

bool ProductionMigrationBootGuard::featureActivationAllowed() const {
    return false;
}

} // namespace production
} // namespace rangelink

#endif
