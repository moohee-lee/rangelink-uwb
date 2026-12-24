#include "rangelink_production/platform_wifi.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace detail {

WifiCredentialWork::WifiCredentialWork() : candidate{}, journal{} {}
WifiCredentialWork::~WifiCredentialWork() {
    CryptoProvider::secureZero(this, sizeof(*this));
}

StoredStaCredentials::StoredStaCredentials()
    : valid_(false), ssid_length_(0), psk_length_(0) {
    memset(ssid_, 0, sizeof(ssid_));
    memset(psk_, 0, sizeof(psk_));
}

StoredStaCredentials::~StoredStaCredentials() { clear(); }

bool StoredStaCredentials::capture(const PersistentState &state) {
    clear();
    const PersistentProvisioning &provisioning = state.provisioning;
    if (!provisioning.wifi_provisioned ||
        provisioning.wifi_ssid_length == 0 ||
        provisioning.wifi_ssid_length > sizeof(ssid_) ||
        provisioning.wifi_psk_length > sizeof(psk_)) {
        return false;
    }
    memcpy(ssid_, provisioning.wifi_ssid,
           provisioning.wifi_ssid_length);
    memcpy(psk_, provisioning.wifi_psk,
           provisioning.wifi_psk_length);
    ssid_length_ = provisioning.wifi_ssid_length;
    psk_length_ = provisioning.wifi_psk_length;
    valid_ = true;
    return true;
}

bool StoredStaCredentials::capture(const WifiCredential &credential) {
    clear();
    if (!wifiCredentialValid(credential)) return false;
    memcpy(ssid_, credential.ssid, credential.ssid_length);
    memcpy(psk_, credential.psk, credential.psk_length);
    ssid_length_ = credential.ssid_length;
    psk_length_ = credential.psk_length;
    valid_ = true;
    return true;
}

bool StoredStaCredentials::copyTo(
    uint8_t *ssid,
    size_t ssid_capacity,
    uint8_t &ssid_length,
    uint8_t *psk,
    size_t psk_capacity,
    uint8_t &psk_length
) const {
    ssid_length = 0;
    psk_length = 0;
    if (ssid != nullptr && ssid_capacity != 0) {
        CryptoProvider::secureZero(ssid, ssid_capacity);
    }
    if (psk != nullptr && psk_capacity != 0) {
        CryptoProvider::secureZero(psk, psk_capacity);
    }
    if (!valid_ || ssid == nullptr || psk == nullptr ||
        ssid_capacity < ssid_length_ || psk_capacity < psk_length_) {
        return false;
    }
    memcpy(ssid, ssid_, ssid_length_);
    memcpy(psk, psk_, psk_length_);
    ssid_length = ssid_length_;
    psk_length = psk_length_;
    return true;
}

bool StoredStaCredentials::valid() const { return valid_; }

void StoredStaCredentials::clear() {
    CryptoProvider::secureZero(ssid_, sizeof(ssid_));
    CryptoProvider::secureZero(psk_, sizeof(psk_));
    ssid_length_ = 0;
    psk_length_ = 0;
    valid_ = false;
}

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
const uint8_t *StoredStaCredentials::testOnlySsidStorage() const {
    return ssid_;
}
const uint8_t *StoredStaCredentials::testOnlyPskStorage() const {
    return psk_;
}
#endif

} // namespace detail
} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32)

#include <esp_heap_caps.h>
#include <esp_wifi.h>
#include <network_provisioning/scheme_ble.h>

#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint64_t kMaximumPhysicalProvisioningWindowMs = 120000;
constexpr uint64_t kSoftApSuccessObservationWindowMs = 10000;
constexpr uint64_t kStoredStaAssociationTimeoutMs = 30000;
constexpr uint32_t kInitialReconnectBackoffMs = 1000;
constexpr uint32_t kMaximumReconnectBackoffMs = 60000;
constexpr uint8_t kProvisioningServiceUuid[16] = {
    0x7a, 0x0a, 0x20, 0x01, 0x7e, 0x6d, 0x4f, 0x42,
    0x9a, 0x39, 0x54, 0xb8, 0x3f, 0x13, 0x40, 0x01,
};

size_t boundedLength(const uint8_t *bytes, size_t capacity) {
    size_t length = 0;
    while (length < capacity && bytes[length] != 0) ++length;
    return length;
}

bool stationHasIpv4() {
    return WiFi.status() == WL_CONNECTED &&
        static_cast<uint32_t>(WiFi.localIP()) != 0;
}

} // namespace

bool platformProbeWifiDriverOffline() {
    wifi_init_config_t configuration = WIFI_INIT_CONFIG_DEFAULT();
    if (esp_wifi_init(&configuration) != ESP_OK) return false;
    bool ok = esp_wifi_set_storage(WIFI_STORAGE_RAM) == ESP_OK &&
        esp_wifi_set_mode(WIFI_MODE_NULL) == ESP_OK;
    wifi_mode_t observed = WIFI_MODE_MAX;
    ok = esp_wifi_get_mode(&observed) == ESP_OK &&
        observed == WIFI_MODE_NULL && ok;
    // A probe-owned driver is always torn down before any credential-bearing
    // application initialization.  Deinit failure makes health fail closed.
    ok = esp_wifi_deinit() == ESP_OK && ok;
    return ok;
}

WifiProvisioningRecovery::WifiProvisioningRecovery()
    : persistent_state_(nullptr),
      atomic_store_(nullptr),
      blob_store_(nullptr),
      wifi_journal_store_(nullptr),
      wifi_credential_store_(nullptr),
      wifi_setup_secret_store_(nullptr),
      hardware_security_ready_(false),
      provisioning_allowed_(false),
      manager_initialized_(false),
      provisioning_active_(false),
      credential_queue_overflowed_(false),
      credential_pending_(false),
      credential_success_event_(false),
      credential_failure_event_(false),
      credential_staged_(false),
      softap_submission_(false),
      softap_connect_started_(false),
      softap_accepting_credentials_(false),
      provisioning_expires_at_ms_(0),
      softap_connect_deadline_ms_(0),
      softap_success_shutdown_at_ms_(0),
      softap_failure_shutdown_at_ms_(0),
      credential_commit_retry_at_ms_(0),
      credential_commit_deadline_ms_(0),
      current_now_ms_(0),
      stored_sta_connect_deadline_ms_(0),
      next_connect_attempt_ms_(0),
      reconnect_backoff_ms_(kInitialReconnectBackoffMs),
      pending_ssid_length_(0),
      pending_psk_length_(0),
      stored_sta_credentials_(),
      credential_journal_{},
      credential_journal_ready_(false),
      last_failure_(WifiCredentialFailure::None),
      softap_service_(),
      stored_sta_only_(false),
      stored_sta_config_applied_(false),
      queue_mux_(portMUX_INITIALIZER_UNLOCKED),
      state_value_(ProductionWifiState::Disabled) {
    memset(pending_ssid_, 0, sizeof(pending_ssid_));
    memset(pending_psk_, 0, sizeof(pending_psk_));
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2
    memset(&security2_params_, 0, sizeof(security2_params_));
#endif
}

WifiProvisioningRecovery::~WifiProvisioningRecovery() { shutdown(); }

bool WifiProvisioningRecovery::begin(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    WifiCredentialJournalBlobStore &journal_store,
    WifiCredentialBlobStore &credential_store,
    WifiSetupSecretStore &setup_secret_store,
    bool hardware_security_ready
) {
    stopProvisioning();
    stored_sta_credentials_.clear();
    stored_sta_only_ = false;
    persistent_state_ = &state;
    atomic_store_ = &atomic_store;
    blob_store_ = &blob_store;
    wifi_journal_store_ = &journal_store;
    wifi_credential_store_ = &credential_store;
    wifi_setup_secret_store_ = &setup_secret_store;
    hardware_security_ready_ = hardware_security_ready;
    provisioning_allowed_ = true;
    stored_sta_connect_deadline_ms_ = 0;
    next_connect_attempt_ms_ = 0;
    reconnect_backoff_ms_ = kInitialReconnectBackoffMs;
    stored_sta_config_applied_ = false;
    credential_journal_ready_ = false;
    credential_staged_ = false;
    softap_submission_ = false;
    softap_connect_started_ = false;
    softap_connect_deadline_ms_ = 0;
    softap_success_shutdown_at_ms_ = 0;
    current_now_ms_ = 0;
    last_failure_ = WifiCredentialFailure::None;
    CryptoProvider::secureZero(
        &credential_journal_, sizeof(credential_journal_));
    if (!hardware_security_ready_) {
        state_value_ = ProductionWifiState::Disabled;
        return false;
    }
    WiFi.persistent(false);
    if (!WiFi.mode(WIFI_STA) || esp_wifi_set_storage(WIFI_STORAGE_RAM) != ESP_OK) {
        state_value_ = ProductionWifiState::Disabled;
        return false;
    }
    AtomicPersistentStore::ScratchLease scratch =
        atomic_store.acquireScratchLease();
    constexpr size_t credential_offset =
        (sizeof(WifiCredential) + 7U) & ~size_t(7U);
    if (!scratch.valid() ||
        scratch.capacity() < credential_offset + kWifiCredentialWorkspaceBytes) {
        state_value_ = ProductionWifiState::PersistenceError;
        return false;
    }
    WifiCredential *active = reinterpret_cast<WifiCredential *>(scratch.data());
    uint8_t *workspace = scratch.data() + credential_offset;
    WifiCredentialRecovery recovered = recoverWifiCredentialJournal(
        journal_store, workspace, scratch.capacity() - credential_offset);
    if (recovered.status == WifiCredentialRecoveryStatus::Absent &&
        state.provisioning.wifi_provisioned) {
        WifiCredential *legacy = active;
        CryptoProvider::secureZero(legacy, sizeof(*legacy));
        legacy->generation = 1;
        legacy->ssid_length = state.provisioning.wifi_ssid_length;
        legacy->psk_length = state.provisioning.wifi_psk_length;
        if (legacy->ssid_length <= sizeof(legacy->ssid) &&
            legacy->psk_length <= sizeof(legacy->psk)) {
            memcpy(legacy->ssid, state.provisioning.wifi_ssid,
                   legacy->ssid_length);
            memcpy(legacy->psk, state.provisioning.wifi_psk,
                   legacy->psk_length);
        }
        if (bootstrapWifiCredentialRuntime(
                journal_store, credential_store, *legacy, workspace,
                scratch.capacity() - credential_offset,
                credential_journal_) !=
            WifiCredentialRuntimeStatus::Advanced) {
            scratch.release();
            state_value_ = ProductionWifiState::PersistenceError;
            return false;
        }
    }
    CryptoProvider::secureZero(active, sizeof(*active));
    WifiCredentialRuntimeStatus reconciled = reconcileWifiCredentialRuntime(
        journal_store, credential_store, workspace,
        scratch.capacity() - credential_offset, credential_journal_, *active);
    if (reconciled == WifiCredentialRuntimeStatus::CleanupPending &&
        credential_journal_.phase == WifiCredentialPhase::ResetPending) {
        scratch.release();
        stored_sta_credentials_.clear();
        credential_journal_ready_ = false;
        if (!clearLegacyWifiMirror() ||
            finalizeWifiCredentialReset(
                journal_store, credential_store, credential_journal_) !=
                WifiCredentialRuntimeStatus::Advanced) {
            state_value_ = ProductionWifiState::PersistenceError;
            return false;
        }
        state_value_ = ProductionWifiState::CredentialsMissing;
        return true;
    }
    if (reconciled == WifiCredentialRuntimeStatus::InvalidState &&
        !state.provisioning.wifi_provisioned) {
        scratch.release();
        state_value_ = ProductionWifiState::CredentialsMissing;
        return true;
    }
    if (reconciled == WifiCredentialRuntimeStatus::CandidatePending) {
        // A reboot proves that no live DHCP lease is carried across the cut.
        // Discard the unvalidated candidate and retain the exact old active
        // slot before any automatic STA connection is attempted.
        const WifiCredentialRuntimeStatus abandoned =
            abandonWifiCredentialCandidate(
                journal_store, credential_store, credential_journal_,
                workspace, scratch.capacity() - credential_offset);
        if (abandoned != WifiCredentialRuntimeStatus::Advanced) {
            scratch.release();
            state_value_ = ProductionWifiState::PersistenceError;
            return false;
        }
        CryptoProvider::secureZero(active, sizeof(*active));
        reconciled = reconcileWifiCredentialRuntime(
            journal_store, credential_store, workspace,
            scratch.capacity() - credential_offset, credential_journal_,
            *active);
    }
    const bool captured = reconciled == WifiCredentialRuntimeStatus::Ready &&
        stored_sta_credentials_.capture(*active);
    scratch.release();
    if (!captured) {
        state_value_ = reconciled == WifiCredentialRuntimeStatus::Quarantined
            ? ProductionWifiState::PersistenceError
            : ProductionWifiState::CredentialsMissing;
        return false;
    }
    credential_journal_ready_ = true;
    if (!synchronizeLegacyWifiMirror()) {
        state_value_ = ProductionWifiState::PersistenceError;
        return false;
    }
    return startStoredConnection();
}

bool WifiProvisioningRecovery::beginStoredStaOnly(
    PersistentState &state,
    bool hardware_security_ready
) {
    stopProvisioning();
    stored_sta_credentials_.clear();
    stored_sta_only_ = false;
    persistent_state_ = nullptr;
    atomic_store_ = nullptr;
    blob_store_ = nullptr;
    wifi_journal_store_ = nullptr;
    wifi_credential_store_ = nullptr;
    wifi_setup_secret_store_ = nullptr;
    hardware_security_ready_ = hardware_security_ready;
    provisioning_allowed_ = false;
    stored_sta_connect_deadline_ms_ = 0;
    next_connect_attempt_ms_ = 0;
    reconnect_backoff_ms_ = kInitialReconnectBackoffMs;
    stored_sta_config_applied_ = false;
    credential_journal_ready_ = false;
    credential_staged_ = false;
    softap_submission_ = false;
    softap_connect_started_ = false;
    softap_connect_deadline_ms_ = 0;
    softap_success_shutdown_at_ms_ = 0;
    current_now_ms_ = 0;
    last_failure_ = WifiCredentialFailure::None;
    if (!hardware_security_ready_) {
        state_value_ = ProductionWifiState::Disabled;
        return false;
    }
    if (!stored_sta_credentials_.capture(state)) {
        state_value_ = ProductionWifiState::CredentialsMissing;
        return false;
    }
    stored_sta_only_ = true;
    WiFi.persistent(false);
    if (!WiFi.mode(WIFI_STA) ||
        esp_wifi_set_storage(WIFI_STORAGE_RAM) != ESP_OK) {
        stored_sta_credentials_.clear();
        stored_sta_only_ = false;
        state_value_ = ProductionWifiState::Disabled;
        return false;
    }
    // Association is a retryable runtime operation. Once driver mode/storage
    // and the owned snapshot are ready, a transient config/start/connect
    // failure leaves the instance in Backoff so loop() can retry without the
    // already-scrubbed PersistentState. Only an invariant/copy failure is
    // terminal here.
    if (!startStoredConnection() && state_value_ != ProductionWifiState::Backoff) {
        stored_sta_credentials_.clear();
        stored_sta_only_ = false;
        return false;
    }
    return true;
}

bool WifiProvisioningRecovery::startStoredConnection() {
    // An association attempt owns the station until it succeeds or reaches its
    // explicit deadline. Re-entering esp_wifi_set_config() while that attempt
    // is active is rejected by ESP-IDF and used to corrupt the retry state.
    if (state_value_ == ProductionWifiState::Connecting) return true;
    power_mode_ = -1;
    wifi_config_t configuration = {};
    if (!hardware_security_ready_) return false;
    if (stored_sta_only_ || credential_journal_ready_) {
        uint8_t ssid_length = 0;
        uint8_t psk_length = 0;
        if (!stored_sta_credentials_.copyTo(
                configuration.sta.ssid, sizeof(configuration.sta.ssid),
                ssid_length, configuration.sta.password,
                sizeof(configuration.sta.password), psk_length)) {
            CryptoProvider::secureZero(&configuration, sizeof(configuration));
            state_value_ = ProductionWifiState::Disabled;
            return false;
        }
    } else {
        if (persistent_state_ == nullptr ||
            !persistent_state_->provisioning.wifi_provisioned) return false;
        const PersistentProvisioning &provisioning =
            persistent_state_->provisioning;
        if (provisioning.wifi_ssid_length == 0 ||
            provisioning.wifi_ssid_length > sizeof(configuration.sta.ssid) ||
            provisioning.wifi_psk_length >
                sizeof(configuration.sta.password)) {
            return false;
        }
        memcpy(configuration.sta.ssid, provisioning.wifi_ssid,
               provisioning.wifi_ssid_length);
        memcpy(configuration.sta.password, provisioning.wifi_psk,
               provisioning.wifi_psk_length);
    }
    bool prepared = esp_wifi_set_storage(WIFI_STORAGE_RAM) == ESP_OK;
    if (prepared && !stored_sta_config_applied_) {
        prepared = esp_wifi_set_config(WIFI_IF_STA, &configuration) == ESP_OK;
        stored_sta_config_applied_ = prepared;
    }
    if (!prepared || esp_wifi_start() != ESP_OK || esp_wifi_connect() != ESP_OK) {
        CryptoProvider::secureZero(&configuration, sizeof(configuration));
        stored_sta_connect_deadline_ms_ = 0;
        state_value_ = ProductionWifiState::Backoff;
        return false;
    }
    CryptoProvider::secureZero(&configuration, sizeof(configuration));
    stored_sta_connect_deadline_ms_ = 0;
    next_connect_attempt_ms_ = 0;
    state_value_ = ProductionWifiState::Connecting;
    return true;
}

void WifiProvisioningRecovery::scheduleStoredConnectionRetry(uint64_t now_ms) {
    stored_sta_connect_deadline_ms_ = 0;
    next_connect_attempt_ms_ = core::saturatingAddMilliseconds(
        now_ms, reconnect_backoff_ms_);
    reconnect_backoff_ms_ = reconnect_backoff_ms_ >=
            kMaximumReconnectBackoffMs / 2U
        ? kMaximumReconnectBackoffMs
        : reconnect_backoff_ms_ * 2U;
    state_value_ = ProductionWifiState::Backoff;
}

bool WifiProvisioningRecovery::synchronizeLegacyWifiMirror() {
    if (persistent_state_ == nullptr || atomic_store_ == nullptr ||
        blob_store_ == nullptr || !stored_sta_credentials_.valid()) return false;
    PersistentProvisioning &provisioning = persistent_state_->provisioning;
    uint8_t ssid_length = 0;
    uint8_t psk_length = 0;
    uint8_t ssid[kPersistentWifiSsidMaximumBytes] = {};
    uint8_t psk[kPersistentWifiPskMaximumBytes] = {};
    const bool copied = stored_sta_credentials_.copyTo(
        ssid, sizeof(ssid), ssid_length, psk, sizeof(psk), psk_length);
    const bool already_exact = copied && provisioning.wifi_provisioned &&
        provisioning.wifi_ssid_length == ssid_length &&
        provisioning.wifi_psk_length == psk_length &&
        CryptoProvider::constantTimeEqual(
            provisioning.wifi_ssid, ssid, ssid_length) &&
        CryptoProvider::constantTimeEqual(
            provisioning.wifi_psk, psk, psk_length);
    if (!copied || already_exact) {
        CryptoProvider::secureZero(ssid, sizeof(ssid));
        CryptoProvider::secureZero(psk, sizeof(psk));
        return copied;
    }
    CryptoProvider::secureZero(
        provisioning.wifi_ssid, sizeof(provisioning.wifi_ssid));
    CryptoProvider::secureZero(
        provisioning.wifi_psk, sizeof(provisioning.wifi_psk));
    provisioning.wifi_provisioned = true;
    provisioning.wifi_ssid_length = ssid_length;
    provisioning.wifi_psk_length = psk_length;
    memcpy(provisioning.wifi_ssid, ssid, ssid_length);
    memcpy(provisioning.wifi_psk, psk, psk_length);
    CryptoProvider::secureZero(ssid, sizeof(ssid));
    CryptoProvider::secureZero(psk, sizeof(psk));
    if (atomic_store_->commit(*blob_store_, *persistent_state_) ==
        StateCodecStatus::Ok) return true;
    if (atomic_store_->load(*blob_store_, *persistent_state_) !=
        StateCodecStatus::Ok) clearPersistentState(*persistent_state_);
    return false;
}

bool WifiProvisioningRecovery::clearLegacyWifiMirror() {
    if (persistent_state_ == nullptr || atomic_store_ == nullptr ||
        blob_store_ == nullptr) return false;
    PersistentProvisioning &provisioning = persistent_state_->provisioning;
    if (!provisioning.wifi_provisioned &&
        provisioning.wifi_ssid_length == 0 &&
        provisioning.wifi_psk_length == 0) return true;
    provisioning.wifi_provisioned = false;
    provisioning.wifi_ssid_length = 0;
    provisioning.wifi_psk_length = 0;
    CryptoProvider::secureZero(
        provisioning.wifi_ssid, sizeof(provisioning.wifi_ssid));
    CryptoProvider::secureZero(
        provisioning.wifi_psk, sizeof(provisioning.wifi_psk));
    if (atomic_store_->commit(*blob_store_, *persistent_state_) ==
        StateCodecStatus::Ok) return true;
    if (atomic_store_->load(*blob_store_, *persistent_state_) !=
        StateCodecStatus::Ok) clearPersistentState(*persistent_state_);
    return false;
}

bool WifiProvisioningRecovery::openPhysicalProvisioningWindow(
    uint64_t now_ms,
    uint64_t duration_ms
) {
    if (!provisioning_allowed_ || !hardware_security_ready_ ||
        persistent_state_ == nullptr ||
        duration_ms == 0 || duration_ms > kMaximumPhysicalProvisioningWindowMs ||
        !persistent_state_->provisioning.wifi_security2_provisioned ||
        provisioning_active_) return false;

#if !defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) || \
    !CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2
    // Security 0/1 are never a production fallback. The stock Arduino-ESP32
    // SDK used by the diagnostic build reaches this fail-closed branch.
    (void)now_ms;
    (void)duration_ms;
    return false;
#else

    network_prov_mgr_config_t configuration = {};
    configuration.scheme = network_prov_scheme_ble;
    network_prov_event_handler_t no_scheme_handler = NETWORK_PROV_EVENT_HANDLER_NONE;
    memcpy(&configuration.scheme_event_handler, &no_scheme_handler,
           sizeof(no_scheme_handler));
    configuration.app_event_handler.event_cb = provisioningEvent;
    configuration.app_event_handler.user_data = this;
    if (network_prov_mgr_init(configuration) != ESP_OK) return false;
    manager_initialized_ = true;
    uint8_t uuid[16] = {};
    memcpy(uuid, kProvisioningServiceUuid, sizeof(uuid));
    if (network_prov_scheme_ble_set_service_uuid(uuid) != ESP_OK) {
        stopProvisioning();
        return false;
    }
    const PersistentProvisioning &provisioning = persistent_state_->provisioning;
    security2_params_.salt = reinterpret_cast<const char *>(
        provisioning.wifi_security2_salt
    );
    security2_params_.salt_len = provisioning.wifi_security2_salt_length;
    security2_params_.verifier = reinterpret_cast<const char *>(
        provisioning.wifi_security2_verifier
    );
    security2_params_.verifier_len = provisioning.wifi_security2_verifier_length;
    char service_name[24] = {};
    const int service_length = snprintf(
        service_name, sizeof(service_name), "RL2-%02X%02X%02X",
        provisioning.board_id.bytes[13], provisioning.board_id.bytes[14],
        provisioning.board_id.bytes[15]
    );
    if (service_length <= 0 || static_cast<size_t>(service_length) >= sizeof(service_name) ||
        network_prov_mgr_start_provisioning(
            NETWORK_PROV_SECURITY_2, &security2_params_, service_name, nullptr
        ) != ESP_OK) {
        stopProvisioning();
        return false;
    }
    provisioning_active_ = true;
    provisioning_expires_at_ms_ = core::saturatingAddMilliseconds(now_ms, duration_ms);
    state_value_ = ProductionWifiState::ProvisioningWindow;
    return true;
#endif
}

bool WifiProvisioningRecovery::openPhysicalSoftApWindow(
    uint64_t now_ms,
    uint64_t duration_ms
) {
    if (!provisioning_allowed_ || !hardware_security_ready_ ||
        persistent_state_ == nullptr || wifi_setup_secret_store_ == nullptr ||
        duration_ms == 0 || duration_ms > kMaximumPhysicalProvisioningWindowMs) {
        return false;
    }
    physical_setup_completed_ = false;
    // A physical setup window has exclusive ownership of station association.
    // Stop any existing provisioning window as well as any old stored-
    // credential attempt. A repeated physical gesture therefore creates a
    // fresh session instead of clearing credentials and then reporting ap=0.
    (void)esp_wifi_disconnect();
    stored_sta_connect_deadline_ms_ = 0;
    next_connect_attempt_ms_ = 0;
    stored_sta_config_applied_ = false;
    stopProvisioning();
    if (!softap_service_.begin(
            *persistent_state_, *wifi_setup_secret_store_, *this, now_ms,
            duration_ms)) {
        state_value_ = stored_sta_credentials_.valid()
            ? ProductionWifiState::Backoff
            : ProductionWifiState::CredentialsMissing;
        return false;
    }
    provisioning_active_ = true;
    provisioning_expires_at_ms_ = core::saturatingAddMilliseconds(
        now_ms, duration_ms);
    portENTER_CRITICAL(&queue_mux_);
    softap_accepting_credentials_ = true;
    portEXIT_CRITICAL(&queue_mux_);
    current_now_ms_ = now_ms;
    last_failure_ = WifiCredentialFailure::None;
    state_value_ = ProductionWifiState::ProvisioningWindow;
    return true;
}

bool WifiProvisioningRecovery::acceptSoftApCredentials(
    const WifiSetupSubmission &submission
) {
    if (submission.ssid_length == 0 ||
        submission.ssid_length > sizeof(pending_ssid_) ||
        submission.psk_length > sizeof(pending_psk_)) return false;
    bool accepted = false;
    portENTER_CRITICAL(&queue_mux_);
    if (softap_accepting_credentials_ && !credential_pending_) {
        CryptoProvider::secureZero(pending_ssid_, sizeof(pending_ssid_));
        CryptoProvider::secureZero(pending_psk_, sizeof(pending_psk_));
        memcpy(pending_ssid_, submission.ssid, submission.ssid_length);
        memcpy(pending_psk_, submission.psk, submission.psk_length);
        pending_ssid_length_ = submission.ssid_length;
        pending_psk_length_ = submission.psk_length;
        credential_pending_ = true;
        softap_submission_ = true;
        accepted = true;
    }
    portEXIT_CRITICAL(&queue_mux_);
    return accepted;
}

void WifiProvisioningRecovery::provisioningEvent(
    void *user_data,
    network_prov_cb_event_t event,
    void *event_data
) {
    if (user_data != nullptr) {
        static_cast<WifiProvisioningRecovery *>(user_data)->onProvisioningEvent(event, event_data);
    }
}

void WifiProvisioningRecovery::onProvisioningEvent(
    network_prov_cb_event_t event,
    void *event_data
) {
    if (event == NETWORK_PROV_WIFI_CRED_RECV && event_data != nullptr) {
        const wifi_sta_config_t *credentials =
            static_cast<const wifi_sta_config_t *>(event_data);
        const size_t ssid_length = boundedLength(credentials->ssid, sizeof(credentials->ssid));
        const size_t psk_length = boundedLength(credentials->password,
                                                sizeof(credentials->password));
        portENTER_CRITICAL(&queue_mux_);
        if (credential_pending_) {
            credential_queue_overflowed_ = true;
        } else if (ssid_length > 0 && ssid_length <= sizeof(pending_ssid_) &&
                   psk_length <= sizeof(pending_psk_)) {
            memset(pending_ssid_, 0, sizeof(pending_ssid_));
            memset(pending_psk_, 0, sizeof(pending_psk_));
            memcpy(pending_ssid_, credentials->ssid, ssid_length);
            memcpy(pending_psk_, credentials->password, psk_length);
            pending_ssid_length_ = static_cast<uint8_t>(ssid_length);
            pending_psk_length_ = static_cast<uint8_t>(psk_length);
            credential_pending_ = true;
        } else {
            credential_queue_overflowed_ = true;
        }
        portEXIT_CRITICAL(&queue_mux_);
    } else if (event == NETWORK_PROV_WIFI_CRED_SUCCESS) {
        portENTER_CRITICAL(&queue_mux_);
        credential_success_event_ = true;
        credential_failure_event_ = false;
        portEXIT_CRITICAL(&queue_mux_);
    } else if (event == NETWORK_PROV_WIFI_CRED_FAIL) {
        WifiCredentialFailure safe_failure = WifiCredentialFailure::NetworkUnreachable;
        if (event_data != nullptr) {
            const network_prov_wifi_sta_fail_reason_t reason =
                *static_cast<const network_prov_wifi_sta_fail_reason_t *>(
                    event_data);
            safe_failure = reason == NETWORK_PROV_WIFI_STA_AUTH_ERROR
                ? WifiCredentialFailure::AuthFailed
                : reason == NETWORK_PROV_WIFI_STA_AP_NOT_FOUND
                    ? WifiCredentialFailure::SsidNotFound
                    : WifiCredentialFailure::NetworkUnreachable;
        }
        portENTER_CRITICAL(&queue_mux_);
        credential_failure_event_ = true;
        credential_success_event_ = false;
        last_failure_ = safe_failure;
        portEXIT_CRITICAL(&queue_mux_);
    }
}

void WifiProvisioningRecovery::failCredentialStorage(uint8_t err) {
    // Stop station/mutations immediately, keeping only authenticated status
    // observation briefly available. Never retry a partially committed store
    // in this boot without an explicit physical setup/recovery transition.
    (void)esp_wifi_disconnect();
    portENTER_CRITICAL(&queue_mux_);
    softap_accepting_credentials_ = false;
    credential_pending_ = false;
    CryptoProvider::secureZero(pending_ssid_, sizeof(pending_ssid_));
    CryptoProvider::secureZero(pending_psk_, sizeof(pending_psk_));
    pending_ssid_length_ = 0;
    pending_psk_length_ = 0;
    portEXIT_CRITICAL(&queue_mux_);
    last_failure_ = WifiCredentialFailure::StorageError;
    state_value_ = ProductionWifiState::PersistenceError;
#if defined(RANGELINK_INTEGRATION)
    Serial.printf(
        "[RANGELINK][INTEGRATION] Wi-Fi store failed stage=%u internal=%u largest=%u\n",
        static_cast<unsigned>(err),
        static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
        static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#else
    (void)err;
#endif
    if (softap_service_.active()) {
        softap_service_.markFailure(last_failure_);
        softap_failure_shutdown_at_ms_ = core::saturatingAddMilliseconds(
            current_now_ms_, kSoftApSuccessObservationWindowMs);
    } else {
        stopProvisioning();
    }
}

void WifiProvisioningRecovery::processCredentialQueue() {
    bool pending = false;
    bool overflow = false;
    bool success = false;
    bool failure = false;
    portENTER_CRITICAL(&queue_mux_);
    pending = credential_pending_;
    overflow = credential_queue_overflowed_;
    success = credential_success_event_;
    failure = credential_failure_event_;
    if (overflow) {
        credential_queue_overflowed_ = false;
    }
    portEXIT_CRITICAL(&queue_mux_);

    if (overflow) {
        last_failure_ = WifiCredentialFailure::InternalRetry;
        esp_wifi_disconnect();
        stopProvisioning();
        state_value_ = ProductionWifiState::PersistenceError;
        return;
    }
    if (!pending && (success || failure)) {
        portENTER_CRITICAL(&queue_mux_);
        credential_success_event_ = false;
        credential_failure_event_ = false;
        last_failure_ = WifiCredentialFailure::InternalRetry;
        portEXIT_CRITICAL(&queue_mux_);
        state_value_ = ProductionWifiState::ProvisioningWindow;
        return;
    }
    if (!pending) return;
    if (atomic_store_ == nullptr || wifi_journal_store_ == nullptr ||
        wifi_credential_store_ == nullptr) {
        failCredentialStorage(1);
        return;
    }

    detail::WifiCredentialWork working;
    WifiCredential *candidate = &working.candidate;
    uint8_t *workspace = working.journal;
    candidate->ssid_length = pending_ssid_length_;
    candidate->psk_length = pending_psk_length_;
    if (credential_journal_ready_ &&
        credential_journal_.active_generation == UINT64_MAX) {
        failCredentialStorage(3);
        return;
    }
    candidate->generation = credential_journal_ready_
        ? credential_journal_.active_generation + 1U
        : 1U;
    memcpy(candidate->ssid, pending_ssid_, candidate->ssid_length);
    memcpy(candidate->psk, pending_psk_, candidate->psk_length);

    if (credential_journal_ready_ && !credential_staged_) {
        const WifiCredentialRuntimeStatus staged = stageWifiCredentialCandidate(
            *wifi_journal_store_, *wifi_credential_store_, credential_journal_,
            *candidate, workspace, sizeof(working.journal));
        if (staged != WifiCredentialRuntimeStatus::Advanced) {
            failCredentialStorage(4);
            return;
        }
        credential_staged_ = true;
    }

    if (softap_submission_) {
        if (!softap_connect_started_) {
            wifi_config_t configuration = {};
            memcpy(configuration.sta.ssid, candidate->ssid,
                   candidate->ssid_length);
            memcpy(configuration.sta.password, candidate->psk,
                   candidate->psk_length);
            // The candidate temporarily replaces the active RAM station
            // configuration. Until it is durably activated, a later stored
            // reconnect must reapply the old active configuration.
            stored_sta_config_applied_ = false;
            stored_sta_connect_deadline_ms_ = 0;
            next_connect_attempt_ms_ = 0;
            const bool started =
                esp_wifi_set_storage(WIFI_STORAGE_RAM) == ESP_OK &&
                esp_wifi_set_config(WIFI_IF_STA, &configuration) == ESP_OK &&
                esp_wifi_connect() == ESP_OK;
            CryptoProvider::secureZero(
                &configuration, sizeof(configuration));
            if (!started) {
                failure = true;
                last_failure_ = WifiCredentialFailure::NetworkUnreachable;
            } else {
                softap_connect_started_ = true;
                softap_connect_deadline_ms_ =
                    core::saturatingAddMilliseconds(current_now_ms_, 30000);
                state_value_ = ProductionWifiState::Connecting;
            }
        }
        if (softap_connect_started_ && stationHasIpv4()) {
            success = true;
        } else if (softap_connect_started_ &&
                   current_now_ms_ >= softap_connect_deadline_ms_) {
            failure = true;
            const wl_status_t observed = WiFi.status();
            last_failure_ = observed == WL_NO_SSID_AVAIL
                ? WifiCredentialFailure::SsidNotFound
                : observed == WL_CONNECT_FAILED
                    ? WifiCredentialFailure::AuthFailed
                    : WifiCredentialFailure::DhcpTimeout;
        }
    }

    if (failure) {
        const WifiCredentialRuntimeStatus abandoned = credential_staged_
            ? abandonWifiCredentialCandidate(
                  *wifi_journal_store_, *wifi_credential_store_,
                  credential_journal_, workspace,
                  sizeof(working.journal))
            : WifiCredentialRuntimeStatus::Advanced;
        if (abandoned != WifiCredentialRuntimeStatus::Advanced) {
            failCredentialStorage(5);
            return;
        }
        portENTER_CRITICAL(&queue_mux_);
        CryptoProvider::secureZero(pending_ssid_, sizeof(pending_ssid_));
        CryptoProvider::secureZero(pending_psk_, sizeof(pending_psk_));
        pending_ssid_length_ = 0;
        pending_psk_length_ = 0;
        credential_pending_ = false;
        credential_failure_event_ = false;
        portEXIT_CRITICAL(&queue_mux_);
        credential_staged_ = false;
        softap_submission_ = false;
        softap_connect_started_ = false;
        softap_connect_deadline_ms_ = 0;
        credential_commit_retry_at_ms_ = 0;
        credential_commit_deadline_ms_ = 0;
        stored_sta_config_applied_ = false;
        (void)esp_wifi_disconnect();
        softap_service_.markFailure(last_failure_);
        state_value_ = ProductionWifiState::ProvisioningWindow;
        return;
    }
    if (!success) return;

    // Reserve the full-state codec only after DHCP, immediately before the
    // durable transaction. HTTPS closes each response's TLS socket, leaving
    // bounded gaps to obtain this INTERNAL arena. Temporary TLS pressure is
    // not a storage failure: wait briefly without mutating either journal.
    if (current_now_ms_ < credential_commit_retry_at_ms_) return;
    AtomicPersistentStore::ScratchLease commit_scratch =
        atomic_store_->acquireScratchLease();
    if (!commit_scratch.valid()) {
        if (credential_commit_deadline_ms_ == 0) {
            credential_commit_deadline_ms_ = core::saturatingAddMilliseconds(
                current_now_ms_, 5000);
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] Wi-Fi commit waiting for TLS workspace release");
#endif
        }
        if (current_now_ms_ >= credential_commit_deadline_ms_) {
            failCredentialStorage(2);
        } else {
            credential_commit_retry_at_ms_ = core::saturatingAddMilliseconds(
                current_now_ms_, 50);
        }
        return;
    }
    // release() scrubs the lease but retains its backing. All remaining
    // operations run on this main owner task, so the mirror commit reuses the
    // reserved arena; the runtime exit guard frees it after this transaction.
    commit_scratch.release();

    WifiCredentialRuntimeStatus advanced = WifiCredentialRuntimeStatus::InvalidState;
    if (!credential_journal_ready_) {
        // Initial provisioning and a completed physical Wi-Fi reset have no
        // active credential journal. Keep the candidate only in zeroizable RAM
        // until association/DHCP succeeds, then atomically bootstrap it as the
        // first authoritative generation.
        advanced = bootstrapWifiCredentialRuntime(
            *wifi_journal_store_, *wifi_credential_store_, *candidate,
            workspace, sizeof(working.journal),
            credential_journal_);
        if (advanced == WifiCredentialRuntimeStatus::Advanced) {
            credential_journal_ready_ = true;
        }
    } else {
        advanced = markWifiCredentialCandidateValidated(
            *wifi_journal_store_, credential_journal_, workspace,
            sizeof(working.journal));
        if (advanced == WifiCredentialRuntimeStatus::Advanced) {
            advanced = activateWifiCredentialCandidate(
                *wifi_journal_store_, *wifi_credential_store_,
                credential_journal_, workspace,
                sizeof(working.journal));
        }
    }
    if (credential_journal_ready_ &&
        advanced == WifiCredentialRuntimeStatus::CleanupPending) {
        WifiCredential active = {};
        advanced = reconcileWifiCredentialRuntime(
            *wifi_journal_store_, *wifi_credential_store_, workspace,
            sizeof(working.journal), credential_journal_, active);
        CryptoProvider::secureZero(&active, sizeof(active));
    }
    const bool activated = advanced == WifiCredentialRuntimeStatus::Advanced ||
        advanced == WifiCredentialRuntimeStatus::Ready;
    const bool captured = activated && stored_sta_credentials_.capture(*candidate);
    if (!captured) {
        failCredentialStorage(6);
        return;
    }
    if (!synchronizeLegacyWifiMirror()) {
        failCredentialStorage(7);
        return;
    }
    portENTER_CRITICAL(&queue_mux_);
    CryptoProvider::secureZero(pending_ssid_, sizeof(pending_ssid_));
    CryptoProvider::secureZero(pending_psk_, sizeof(pending_psk_));
    pending_ssid_length_ = 0;
    pending_psk_length_ = 0;
    credential_pending_ = false;
    credential_success_event_ = false;
    credential_failure_event_ = false;
    portEXIT_CRITICAL(&queue_mux_);
    credential_staged_ = false;
    softap_submission_ = false;
    softap_connect_started_ = false;
    softap_connect_deadline_ms_ = 0;
    credential_commit_retry_at_ms_ = 0;
    credential_commit_deadline_ms_ = 0;
    stored_sta_connect_deadline_ms_ = 0;
    next_connect_attempt_ms_ = 0;
    reconnect_backoff_ms_ = kInitialReconnectBackoffMs;
    stored_sta_config_applied_ = true;
    last_failure_ = WifiCredentialFailure::None;
    physical_setup_completed_ = softap_service_.active();
    softap_service_.markConnected();
    state_value_ = ProductionWifiState::Connected;
    if (softap_service_.active()) {
        // Keep the HTTPS result endpoint alive briefly so the submitting
        // handset can observe CONNECTED before the required AP teardown.
        softap_success_shutdown_at_ms_ = core::saturatingAddMilliseconds(
            current_now_ms_, kSoftApSuccessObservationWindowMs);
    } else {
        stopProvisioning();
    }
}

bool WifiProvisioningRecovery::failPhysicalWifiReset(uint8_t err) {
    state_value_ = ProductionWifiState::PersistenceError;
    last_failure_ = WifiCredentialFailure::StorageError;
#if defined(RANGELINK_INTEGRATION)
    Serial.printf(
        "[RANGELINK][INTEGRATION] Wi-Fi reset failed stage=%u internal=%u largest=%u\n",
        static_cast<unsigned>(err),
        static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
        static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#else
    (void)err;
#endif
    return false;
}

bool WifiProvisioningRecovery::clearWifiCredentialsFromPhysicalReset() {
    if (!provisioning_allowed_ || !hardware_security_ready_ ||
        persistent_state_ == nullptr ||
        atomic_store_ == nullptr || blob_store_ == nullptr) return failPhysicalWifiReset(1);
    // A repeated physical gesture must stop the old HTTPS task and discard
    // its queued submission before mutating the credential journals.
    stopProvisioning();
    (void)esp_wifi_disconnect();
    stored_sta_connect_deadline_ms_ = 0;
    next_connect_attempt_ms_ = 0;
    reconnect_backoff_ms_ = kInitialReconnectBackoffMs;
    stored_sta_config_applied_ = false;
    if (credential_journal_ready_ ||
        credential_journal_.phase == WifiCredentialPhase::ResetPending) {
        if (wifi_journal_store_ == nullptr || wifi_credential_store_ == nullptr) {
            return failPhysicalWifiReset(2);
        }
        AtomicPersistentStore::ScratchLease scratch =
            atomic_store_->acquireScratchLease();
        if (!scratch.valid() ||
            scratch.capacity() < kWifiCredentialWorkspaceBytes) {
            return failPhysicalWifiReset(3);
        }
        const WifiCredentialRuntimeStatus reset = clearWifiCredentialRuntime(
            *wifi_journal_store_, *wifi_credential_store_,
            credential_journal_, scratch.data(), scratch.capacity());
        scratch.release();
        if (reset != WifiCredentialRuntimeStatus::Advanced &&
            reset != WifiCredentialRuntimeStatus::CleanupPending) {
            return failPhysicalWifiReset(4);
        }
        stored_sta_credentials_.clear();
        if (!clearLegacyWifiMirror()) return failPhysicalWifiReset(5);
        if (finalizeWifiCredentialReset(
                *wifi_journal_store_, *wifi_credential_store_,
                credential_journal_) != WifiCredentialRuntimeStatus::Advanced) {
            return failPhysicalWifiReset(6);
        }
        credential_journal_ready_ = false;
    } else if (!clearLegacyWifiMirror()) {
        return failPhysicalWifiReset(5);
    }
    state_value_ = ProductionWifiState::CredentialsMissing;
    return true;
}

void WifiProvisioningRecovery::stopProvisioning() {
    portENTER_CRITICAL(&queue_mux_);
    softap_accepting_credentials_ = false;
    portEXIT_CRITICAL(&queue_mux_);
    if (manager_initialized_) network_prov_mgr_deinit();
    manager_initialized_ = false;
    if (softap_service_.active()) {
        softap_service_.stop();
        if (softap_service_.active()) return;
    }
    provisioning_active_ = false;
    provisioning_expires_at_ms_ = 0;
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2
    CryptoProvider::secureZero(&security2_params_, sizeof(security2_params_));
#endif
    portENTER_CRITICAL(&queue_mux_);
    CryptoProvider::secureZero(pending_ssid_, sizeof(pending_ssid_));
    CryptoProvider::secureZero(pending_psk_, sizeof(pending_psk_));
    pending_ssid_length_ = 0;
    pending_psk_length_ = 0;
    credential_pending_ = false;
    credential_queue_overflowed_ = false;
    credential_success_event_ = false;
    credential_failure_event_ = false;
    portEXIT_CRITICAL(&queue_mux_);
    credential_staged_ = false;
    softap_submission_ = false;
    softap_connect_started_ = false;
    softap_connect_deadline_ms_ = 0;
    softap_success_shutdown_at_ms_ = 0;
    softap_failure_shutdown_at_ms_ = 0;
    credential_commit_retry_at_ms_ = 0;
    credential_commit_deadline_ms_ = 0;
}

void WifiProvisioningRecovery::applyPowerPolicy(uint64_t now_ms) {
    if (!power_policy_.ready() || now_ms < power_retry_at_ms_) return;
    const wifi_ps_type_t desired = power_policy_.active(now_ms)
        ? WIFI_PS_NONE : WIFI_PS_MIN_MODEM;
    if (power_mode_ == static_cast<int>(desired)) return;
    const bool requested = WiFi.setSleep(desired);
    wifi_ps_type_t observed = WIFI_PS_MIN_MODEM;
    const esp_err_t error = esp_wifi_get_ps(&observed);
    const bool applied = requested && error == ESP_OK && observed == desired;
    if (applied) power_mode_ = static_cast<int>(desired);
    else power_retry_at_ms_ = core::saturatingAddMilliseconds(now_ms, 5000);
    const WifiPowerSettings &settings = power_policy_.settings();
    Serial.printf("[RANGELINK][POWERBANK] periodic=%u period_min=%u active_sec=%u active=%u applied=%u ps=%d error=%d\n",
        settings.periodic ? 1U : 0U, static_cast<unsigned>(settings.period_minutes),
        static_cast<unsigned>(settings.active_seconds), desired == WIFI_PS_NONE ? 1U : 0U,
        applied ? 1U : 0U, error == ESP_OK ? static_cast<int>(observed) : -1,
        static_cast<int>(error));
}

void WifiProvisioningRecovery::loop(uint64_t now_ms) {
    if (!hardware_security_ready_) return;
    applyPowerPolicy(now_ms);
    current_now_ms_ = now_ms;
    softap_service_.loop(now_ms);
    if (state_value_ == ProductionWifiState::PersistenceError) {
        if (!softap_service_.active() ||
            (softap_failure_shutdown_at_ms_ != 0 &&
             now_ms >= softap_failure_shutdown_at_ms_)) stopProvisioning();
        return;
    }
    if (softap_success_shutdown_at_ms_ != 0 &&
        now_ms >= softap_success_shutdown_at_ms_) {
        stopProvisioning();
        state_value_ = stationHasIpv4()
            ? ProductionWifiState::Connected
            : ProductionWifiState::Backoff;
        if (state_value_ == ProductionWifiState::Backoff) {
            next_connect_attempt_ms_ = 0;
        }
    }
    if (provisioning_active_ && !manager_initialized_ &&
        !softap_service_.active()) {
        stopProvisioning();
        state_value_ = stored_sta_credentials_.valid()
            ? ProductionWifiState::Backoff
            : ProductionWifiState::CredentialsMissing;
        next_connect_attempt_ms_ = 0;
        return;
    }
    processCredentialQueue();
    if (state_value_ == ProductionWifiState::PersistenceError) return;
    if (provisioning_active_ && now_ms > provisioning_expires_at_ms_) {
        stopProvisioning();
        state_value_ = (stored_sta_only_ && stored_sta_credentials_.valid()) ||
            (credential_journal_ready_ && stored_sta_credentials_.valid()) ||
            (persistent_state_ != nullptr &&
             persistent_state_->provisioning.wifi_provisioned)
            ? ProductionWifiState::Backoff
            : ProductionWifiState::CredentialsMissing;
        next_connect_attempt_ms_ = 0;
    }
    if (stationHasIpv4()) {
        state_value_ = ProductionWifiState::Connected;
        stored_sta_connect_deadline_ms_ = 0;
        reconnect_backoff_ms_ = kInitialReconnectBackoffMs;
        next_connect_attempt_ms_ = 0;
        return;
    }
    const bool credentials_available = stored_sta_only_
        ? stored_sta_credentials_.valid()
        : credential_journal_ready_
            ? stored_sta_credentials_.valid()
            : persistent_state_ != nullptr &&
                persistent_state_->provisioning.wifi_provisioned;
    if (provisioning_active_ || !credentials_available ||
        state_value_ == ProductionWifiState::PersistenceError) return;

    if (state_value_ == ProductionWifiState::Connecting) {
        if (stored_sta_connect_deadline_ms_ == 0) {
            stored_sta_connect_deadline_ms_ = core::saturatingAddMilliseconds(
                now_ms, kStoredStaAssociationTimeoutMs);
        } else if (now_ms >= stored_sta_connect_deadline_ms_) {
            (void)esp_wifi_disconnect();
            scheduleStoredConnectionRetry(now_ms);
        }
        return;
    }

    if (next_connect_attempt_ms_ == 0 || now_ms >= next_connect_attempt_ms_) {
        if (startStoredConnection()) return;
        scheduleStoredConnectionRetry(now_ms);
    }
}

void WifiProvisioningRecovery::shutdown() {
    physical_setup_completed_ = false;
    stopProvisioning();
    wifi_config_t cleared_configuration = {};
    (void)esp_wifi_disconnect();
    (void)esp_wifi_set_config(WIFI_IF_STA, &cleared_configuration);
    (void)esp_wifi_stop();
    CryptoProvider::secureZero(&cleared_configuration,
                               sizeof(cleared_configuration));
    stored_sta_credentials_.clear();
    stored_sta_only_ = false;
    persistent_state_ = nullptr;
    atomic_store_ = nullptr;
    blob_store_ = nullptr;
    wifi_journal_store_ = nullptr;
    wifi_credential_store_ = nullptr;
    hardware_security_ready_ = false;
    provisioning_allowed_ = false;
    credential_journal_ready_ = false;
    CryptoProvider::secureZero(
        &credential_journal_, sizeof(credential_journal_));
    stored_sta_connect_deadline_ms_ = 0;
    next_connect_attempt_ms_ = 0;
    reconnect_backoff_ms_ = kInitialReconnectBackoffMs;
    stored_sta_config_applied_ = false;
    state_value_ = ProductionWifiState::Disabled;
}

ProductionWifiState WifiProvisioningRecovery::state() const { return state_value_; }
bool WifiProvisioningRecovery::connected() const {
    return state_value_ == ProductionWifiState::Connected;
}
bool WifiProvisioningRecovery::storedStaOnly() const {
    return stored_sta_only_ && stored_sta_credentials_.valid() &&
        !provisioning_allowed_ && persistent_state_ == nullptr &&
        atomic_store_ == nullptr && blob_store_ == nullptr;
}
bool WifiProvisioningRecovery::provisioningActive() const { return provisioning_active_; }

bool WifiProvisioningRecovery::takePhysicalSetupCompletion() {
    if (provisioning_active_) return false;
    const bool completed = physical_setup_completed_;
    physical_setup_completed_ = false;
    return completed;
}
bool WifiProvisioningRecovery::credentialQueueOverflowed() const {
    portENTER_CRITICAL(&queue_mux_);
    const bool overflowed = credential_queue_overflowed_;
    portEXIT_CRITICAL(&queue_mux_);
    return overflowed;
}

WifiCredentialFailure WifiProvisioningRecovery::lastFailure() const {
    portENTER_CRITICAL(&queue_mux_);
    const WifiCredentialFailure failure = last_failure_;
    portEXIT_CRITICAL(&queue_mux_);
    return failure;
}

} // namespace production
} // namespace rangelink

#endif
