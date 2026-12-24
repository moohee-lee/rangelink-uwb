#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/persistent_state.h"
#include "rangelink_production/wifi_credential_journal.h"
#include "rangelink_production/wifi_setup_session.h"
#include "rangelink_production/wifi_power_policy.h"

namespace rangelink {
namespace production {
namespace detail {

// DHCP polling and small credential journals do not need the 20 KiB full-
// state codec. This operation-local frame is aligned and wiped on every exit.
struct WifiCredentialWork final {
    WifiCredential candidate;
    alignas(WifiCredentialJournalRecord)
        uint8_t journal[kWifiCredentialWorkspaceBytes];
    WifiCredentialWork();
    ~WifiCredentialWork();
    WifiCredentialWork(const WifiCredentialWork &) = delete;
    WifiCredentialWork &operator=(const WifiCredentialWork &) = delete;
};
static_assert(sizeof(WifiCredentialWork) <= 512,
              "Wi-Fi credential work must remain a small operation frame");

// Narrow owner for the only secrets a stored-STA-only runtime may retain
// after its decoded PersistentState and codec scratch have been scrubbed.
// This class intentionally performs no allocation and never retains a pointer
// into the source state.
class StoredStaCredentials final {
public:
    StoredStaCredentials();
    ~StoredStaCredentials();

    StoredStaCredentials(const StoredStaCredentials &) = delete;
    StoredStaCredentials &operator=(const StoredStaCredentials &) = delete;

    bool capture(const PersistentState &state);
    bool capture(const WifiCredential &credential);
    bool copyTo(
        uint8_t *ssid,
        size_t ssid_capacity,
        uint8_t &ssid_length,
        uint8_t *psk,
        size_t psk_capacity,
        uint8_t &psk_length
    ) const;
    bool valid() const;
    void clear();

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    const uint8_t *testOnlySsidStorage() const;
    const uint8_t *testOnlyPskStorage() const;
#endif

private:
    bool valid_;
    uint8_t ssid_length_;
    uint8_t psk_length_;
    uint8_t ssid_[kPersistentWifiSsidMaximumBytes];
    uint8_t psk_[kPersistentWifiPskMaximumBytes];
};

} // namespace detail
} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include <WiFi.h>
#include <network_provisioning/manager.h>

namespace rangelink {
namespace production {

class WifiSetupCredentialSink {
public:
    virtual ~WifiSetupCredentialSink() {}
    virtual bool acceptSoftApCredentials(
        const WifiSetupSubmission &submission) = 0;
};

class WifiSoftApSetupService final {
public:
    WifiSoftApSetupService();
    ~WifiSoftApSetupService();
    bool begin(
        const PersistentState &state,
        WifiSetupSecretStore &secret_store,
        WifiSetupCredentialSink &sink,
        uint64_t now_ms,
        uint64_t duration_ms);
    void loop(uint64_t now_ms);
    void markFailure(WifiCredentialFailure failure);
    void markConnected();
    void stop();
    bool active() const;

private:
    struct Impl;
    Impl *impl_;
};

// Initializes and queries the Wi-Fi driver in NULL mode, then deinitializes
// it.  It never starts STA/AP, loads credentials, associates, or emits frames.
bool platformProbeWifiDriverOffline();

enum class ProductionWifiState : uint8_t {
    Disabled = 0,
    CredentialsMissing,
    ProvisioningWindow,
    Connecting,
    Connected,
    Backoff,
    PersistenceError,
};

class WifiProvisioningRecovery : public WifiSetupCredentialSink {
public:
    WifiProvisioningRecovery();
    ~WifiProvisioningRecovery();

    bool begin(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store,
        WifiCredentialJournalBlobStore &journal_store,
        WifiCredentialBlobStore &credential_store,
        WifiSetupSecretStore &setup_secret_store,
        bool hardware_security_ready
    );
    // Rescue/migrator runtime: associate only with the already protected
    // last-known-good STA credentials. This mode retains no state writer and
    // permanently refuses provisioning/reset operations for this instance.
    bool beginStoredStaOnly(
        PersistentState &state,
        bool hardware_security_ready
    );
    bool openPhysicalProvisioningWindow(uint64_t now_ms, uint64_t duration_ms);
    bool openPhysicalSoftApWindow(uint64_t now_ms, uint64_t duration_ms);
    bool clearWifiCredentialsFromPhysicalReset();
    void loop(uint64_t now_ms);
    void shutdown();

    ProductionWifiState state() const;
    bool connected() const;
    WifiPowerPolicy &powerPolicy() { return power_policy_; }
    bool storedStaOnly() const;
    bool provisioningActive() const;
    bool takePhysicalSetupCompletion();
    bool credentialQueueOverflowed() const;
    WifiCredentialFailure lastFailure() const;
    bool acceptSoftApCredentials(
        const WifiSetupSubmission &submission) override;

private:
    static void provisioningEvent(
        void *user_data,
        network_prov_cb_event_t event,
        void *event_data
    );
    void onProvisioningEvent(network_prov_cb_event_t event, void *event_data);
    bool startStoredConnection();
    void scheduleStoredConnectionRetry(uint64_t now_ms);
    bool synchronizeLegacyWifiMirror();
    bool clearLegacyWifiMirror();
    bool failPhysicalWifiReset(uint8_t err);
    void stopProvisioning();
    void processCredentialQueue();
    void failCredentialStorage(uint8_t err);
    void applyPowerPolicy(uint64_t now_ms);

    PersistentState *persistent_state_;
    AtomicPersistentStore *atomic_store_;
    StateBlobStore *blob_store_;
    WifiCredentialJournalBlobStore *wifi_journal_store_;
    WifiCredentialBlobStore *wifi_credential_store_;
    WifiSetupSecretStore *wifi_setup_secret_store_;
    bool hardware_security_ready_;
    bool provisioning_allowed_;
    bool manager_initialized_;
    bool provisioning_active_;
    bool credential_queue_overflowed_;
    bool credential_pending_;
    bool credential_success_event_;
    bool credential_failure_event_;
    bool credential_staged_;
    bool softap_submission_;
    bool softap_connect_started_;
    bool softap_accepting_credentials_;
    bool physical_setup_completed_ = false;
    uint64_t provisioning_expires_at_ms_;
    uint64_t softap_connect_deadline_ms_;
    uint64_t softap_success_shutdown_at_ms_;
    uint64_t softap_failure_shutdown_at_ms_;
    uint64_t credential_commit_retry_at_ms_;
    uint64_t credential_commit_deadline_ms_;
    uint64_t current_now_ms_;
    uint64_t stored_sta_connect_deadline_ms_;
    uint64_t next_connect_attempt_ms_;
    uint32_t reconnect_backoff_ms_;
    uint8_t pending_ssid_length_;
    uint8_t pending_psk_length_;
    uint8_t pending_ssid_[kPersistentWifiSsidMaximumBytes];
    uint8_t pending_psk_[kPersistentWifiPskMaximumBytes];
    detail::StoredStaCredentials stored_sta_credentials_;
    WifiCredentialJournalRecord credential_journal_;
    bool credential_journal_ready_;
    WifiCredentialFailure last_failure_;
    WifiSoftApSetupService softap_service_;
    bool stored_sta_only_;
    bool stored_sta_config_applied_;
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2
    network_prov_security2_params_t security2_params_;
#endif
    mutable portMUX_TYPE queue_mux_;
    ProductionWifiState state_value_;
    WifiPowerPolicy power_policy_;
    int power_mode_ = -1;
    uint64_t power_retry_at_ms_ = 0;
};

} // namespace production
} // namespace rangelink

#endif
