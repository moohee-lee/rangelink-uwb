#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/legacy_ota_bridge.h"
#include "rangelink_production/lan_receipt_journal.h"
#include "rangelink_production/factory_identity.h"
#include "rangelink_production/controller_rotation.h"
#include "rangelink_production/owner_recovery.h"
#include "rangelink_production/tls_identity_rotation.h"
#include "rangelink_production/tls_identity_credential.h"
#include "rangelink_production/tls_identity_runtime.h"
#include "rangelink_production/wifi_credential_journal.h"
#include "rangelink_production/trusted_time.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/ota_journal.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/registration_access.h"
#include "rangelink_production/wifi_power_policy.h"
#include "rangelink_production/state_capsule_v5.h"

namespace rangelink {
namespace production {

struct HardwareSecurityStatus {
    bool flash_encryption_enabled;
    bool flash_encryption_release_mode;
    bool secure_boot_enabled;
    // IDF's read-only aggregate validators also cover key/configuration and
    // write-protection fuses that cannot be represented by the five explicit
    // debug/download bits below.
    bool flash_encryption_release_configuration_valid;
    bool secure_boot_release_configuration_valid;
    // Read-only production lifecycle evidence.  Firmware must never burn
    // these fuses: the external factory ceremony owns that irreversible
    // operation and this runtime only verifies its completed result.
    bool uart_rom_download_disabled;
    bool jtag_disabled;
    bool download_decrypt_disabled;
    bool download_encrypt_disabled;
    bool download_cache_disabled;
    bool nvs_keys_partition_present;
    bool protected_state_partition_present;
    bool nvs_keys_loaded;
    bool state_namespace_open;
    bool ota_namespace_open;
    bool state5_namespace_open;
    bool protected_state_initialized;

    bool irreversibleDebugLockdownComplete() const {
        return flash_encryption_release_configuration_valid &&
            secure_boot_release_configuration_valid &&
            uart_rom_download_disabled && jtag_disabled &&
            download_decrypt_disabled && download_encrypt_disabled &&
            download_cache_disabled;
    }

    bool integrationAuthorizationAllowed() const {
        return protected_state_partition_present && state_namespace_open &&
            ota_namespace_open && state5_namespace_open &&
            protected_state_initialized;
    }

    bool productionAuthorizationAllowed() const {
#if defined(RANGELINK_INTEGRATION)
        // The integration image is a deliberately separate, visibly marked
        // build for reversible Hub/application testing on an unlocked lab
        // board. Production builds never compile this branch and still require
        // every irreversible hardware property below.
        return integrationAuthorizationAllowed();
#else
        return flash_encryption_enabled && flash_encryption_release_mode &&
            secure_boot_enabled && irreversibleDebugLockdownComplete() &&
            nvs_keys_partition_present && protected_state_partition_present &&
            nvs_keys_loaded && state_namespace_open && ota_namespace_open &&
            state5_namespace_open && protected_state_initialized;
#endif
    }
};

// Local-only boot health evidence.  This deliberately performs cryptographic
// operations and DER parsing; provisioning flags alone are not health proof.
// No network, clock, DNS, or peer is consulted.
struct OfflineSecurityProbeReport {
    bool protected_store_ready;
    bool identity_fields_complete;
    bool crypto_known_answer;
    bool board_key_pair_matches;
    bool board_fingerprint_matches;
    bool ota_public_key_valid;
    bool tls_certificate_parsed;
    bool tls_private_key_parsed;
    bool tls_key_pair_matches;
    bool product_trust_anchor_valid;
    bool tls_product_ca_path_matches;
    bool tls_single_board_uri_san_matches;

    bool passed() const {
        return protected_store_ready && identity_fields_complete &&
            crypto_known_answer && board_key_pair_matches &&
            board_fingerprint_matches && ota_public_key_valid &&
            tls_certificate_parsed && tls_private_key_parsed &&
            tls_key_pair_matches && product_trust_anchor_valid &&
            tls_product_ca_path_matches &&
            tls_single_board_uri_san_matches;
    }
};

#if defined(ARDUINO_ARCH_ESP32)
OfflineSecurityProbeReport platformProbeOfflineSecurity(
    const HardwareSecurityStatus &hardware,
    const PersistentState &state
);

// Fully validates and describes one operational TLS leaf/key pair. The
// returned descriptor contains digests and UTC validity only; credential bytes
// remain in the caller-owned protected buffer.
bool platformDescribeTlsIdentity(
    const uint8_t board_id[16],
    const uint8_t *certificate_der,
    size_t certificate_length,
    const uint8_t *private_key_der,
    size_t private_key_length,
    uint64_t generation,
    TlsIdentityDescriptor &output
);

// Authenticates both immutable factory mirrors under the release-compiled,
// purpose-limited factory identity authority (distinct from the TLS CA) and
// rebuilds the board/chip/key/certificate observation
// before any normal writer, radio, AP, or network listener may start.
FactoryIdentityStatus platformLoadAndVerifyFactoryIdentity(
    FactoryIdentityBlobStore &store,
    const PersistentState &state,
    uint8_t *workspace,
    size_t workspace_capacity,
    FactoryIdentityBindingV1 &output
);

// Role-1 v4-root adapter for the generic controller-rotation coordinator.
// A successful commit resets controller replay/result state in the same atomic
// persistent-state transaction and performs a full readback before returning.
class EspPersistentControllerAuthorityStateStore final
    : public ControllerAuthorityStateStore {
public:
    EspPersistentControllerAuthorityStateStore(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store
    );

    ControllerAuthorityStateStatus loadControllerAuthority(
        ControllerAuthorityStateView &output
    ) override;
    ControllerAuthorityStateStatus commitControllerAuthority(
        const ControllerAuthorityStateView &expected,
        const ControllerAuthorityStateView &candidate
    ) override;

private:
    PersistentState &state_;
    AtomicPersistentStore &atomic_store_;
    StateBlobStore &blob_store_;
};

class EspPersistentTlsIdentityStateStore final
    : public TlsIdentityActiveStateStore {
public:
    EspPersistentTlsIdentityStateStore(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store
    );

    TlsIdentityActiveStateStatus loadActiveTlsIdentity(
        TlsIdentityDescriptor &output
    ) override;
    TlsIdentityActiveStateStatus commitActiveTlsIdentity(
        const TlsIdentityDescriptor &expected,
        const TlsIdentityCredential &candidate
    ) override;

private:
    PersistentState &state_;
    AtomicPersistentStore &atomic_store_;
    StateBlobStore &blob_store_;
};

class EspTlsIdentityMaterialVerifier final
    : public TlsIdentityMaterialVerifier {
public:
    explicit EspTlsIdentityMaterialVerifier(const uint8_t board_id[16]);
    bool verifyTlsIdentityMaterial(
        const TlsIdentityCredential &credential
    ) override;

private:
    uint8_t board_id_[16];
};
#endif

// This adapter never generates encryption keys and never erases a partition.
// Factory provisioning must install nvs_keys externally before first boot.
class EspProtectedNvsStore final : public StateBlobStore,
                                   public WifiPowerSettingsStore,
                                   public RegistrationAccessStore,
                                   public OtaJournalBlobStore,
                                   public V5CapsuleBlobStore,
                                   public MigrationAuthorityBlobStore,
                                   public MigrationAuthorityCommitJournal,
                                   public MigrationLifecycleBlobStore,
                                   public LegacyOtaBridgeStageBlobStore,
                                   public MigrationOperationalIntentBlobStore,
                                   public LanReceiptJournalBlobStore,
                                   public FactoryIdentityBlobStore,
                                   public ControllerRotationBlobStore,
                                   public OwnerRecoveryBlobStore,
                                   public TlsIdentityRotationBlobStore,
                                   public TlsIdentityCredentialBlobStore,
                                   public WifiCredentialJournalBlobStore,
                                   public WifiCredentialBlobStore,
                                   public WifiSetupSecretStore,
                                   public TrustedTimeAnchorBlobStore {
public:
    EspProtectedNvsStore();
    ~EspProtectedNvsStore() override;

    HardwareSecurityStatus begin();
    bool ready() const;
    const HardwareSecurityStatus &status() const;
    bool readWifiPowerSettings(uint8_t output[kWifiPowerSettingsBytes],
                              bool &present) override;
    bool writeWifiPowerSettings(const uint8_t input[kWifiPowerSettingsBytes]) override;
    RegistrationAccessStorageStatus readRegistrationAccess(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override;
    bool writeRegistrationAccess(
        uint8_t slot, const uint8_t *input, size_t length) override;

    bool readSlot(uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override;
    bool writeSlot(uint8_t slot, const uint8_t *input, size_t length) override;

    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    OtaJournalStorageStatus writeJournalSlot(
        OtaJournalStorageSlot slot,
        const uint8_t *input,
        size_t length
    ) override;

    bool readCapsuleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    bool writeCapsuleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    bool readAuthoritySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    bool writeAuthoritySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    bool readCommitSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    bool writeCommitSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    bool readLifecycleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    bool writeLifecycleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    bool readLegacyBridgeSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    bool writeLegacyBridgeSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    bool readOperationalIntentSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    bool writeOperationalIntentSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    LanReceiptStorageStatus readLanReceiptSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    LanReceiptStorageStatus writeLanReceiptSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    bool readFactoryIdentitySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;

    ControllerRotationStorageStatus readControllerRotationSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    ControllerRotationStorageStatus writeControllerRotationSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    OwnerRecoveryStorageStatus readOwnerRecoverySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    OwnerRecoveryStorageStatus writeOwnerRecoverySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    TlsIdentityRotationStorageStatus readTlsIdentityRotationSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    TlsIdentityRotationStorageStatus writeTlsIdentityRotationSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

    TlsIdentityCredentialStatus readTlsIdentityCredentialSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    TlsIdentityCredentialStatus writeTlsIdentityCredentialSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;
    TlsIdentityCredentialStatus eraseTlsIdentityCredentialSlot(
        uint8_t slot
    ) override;

    WifiCredentialStorageStatus readWifiCredentialJournalSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    WifiCredentialStorageStatus writeWifiCredentialJournalSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;
    WifiCredentialStorageStatus eraseWifiCredentialJournalSlot(
        uint8_t slot
    ) override;
    WifiCredentialStorageStatus readWifiCredentialSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    WifiCredentialStorageStatus writeWifiCredentialSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;
    WifiCredentialStorageStatus eraseWifiCredentialSlot(uint8_t slot) override;
    WifiCredentialStorageStatus readWifiSetupSecret(
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    TrustedTimeAnchorStorageStatus readTrustedTimeAnchorSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    TrustedTimeAnchorStorageStatus writeTrustedTimeAnchorSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

private:
    HardwareSecurityStatus status_;
    uint32_t state_handle_;
    uint32_t ota_handle_;
    uint32_t state5_handle_;
    bool partition_initialized_;
};

} // namespace production
} // namespace rangelink
