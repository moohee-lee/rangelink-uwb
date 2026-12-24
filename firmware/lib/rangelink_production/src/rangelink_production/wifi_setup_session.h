#pragma once

#include <stddef.h>
#include <stdint.h>

#if defined(ARDUINO_ARCH_ESP32)
#include <freertos/FreeRTOS.h>
#include <freertos/portmacro.h>
#else
#include <mutex>
#endif

#include "rangelink_production/wifi_credential_journal.h"

namespace rangelink {
namespace production {

constexpr size_t kWifiSetupSessionTokenBytes = 32;
constexpr uint8_t kWifiSetupMaximumAttempts = 5;
constexpr uint64_t kWifiSetupAttemptWindowMs = 60000;

enum class WifiSetupSessionStatus : uint8_t {
    Closed = 0,
    Open,
    Connecting,
    Connected,
    Failed,
    Expired,
    RateLimited,
};

enum class WifiSetupRequestStatus : uint8_t {
    Accepted = 0,
    InvalidArgument,
    WindowClosed,
    ClientMismatch,
    AuthenticationFailure,
    RateLimited,
    Busy,
};

struct WifiSetupSubmission {
    uint8_t ssid_length;
    uint8_t psk_length;
    uint8_t ssid[kPersistentWifiSsidMaximumBytes];
    uint8_t psk[kPersistentWifiPskMaximumBytes];
};

struct WifiSetupSessionSnapshot {
    WifiSetupSessionStatus status;
    WifiCredentialFailure failure;
};

class WifiSetupSession final {
public:
    WifiSetupSession();
    ~WifiSetupSession();

    bool open(
        uint64_t now_ms,
        uint64_t duration_ms,
        const uint8_t token[kWifiSetupSessionTokenBytes]);
    WifiSetupRequestStatus claimClient(
        uint32_t client_ipv4, uint64_t now_ms,
        uint8_t *session_token = nullptr);
    WifiSetupRequestStatus authorize(
        uint32_t client_ipv4,
        const uint8_t token[kWifiSetupSessionTokenBytes],
        uint64_t now_ms);
    WifiSetupRequestStatus submit(
        uint32_t client_ipv4,
        const uint8_t token[kWifiSetupSessionTokenBytes],
        const WifiSetupSubmission &submission,
        uint64_t now_ms);
    WifiSetupRequestStatus readStatus(
        uint32_t client_ipv4,
        const uint8_t token[kWifiSetupSessionTokenBytes],
        uint64_t now_ms, WifiSetupSessionSnapshot &output);
    void markConnecting();
    void markFailure(WifiCredentialFailure failure);
    void markConnected();
    void expire(uint64_t now_ms);
    void close();

    WifiSetupSessionStatus status() const;
    WifiCredentialFailure failure() const;
    bool active(uint64_t now_ms) const;
    void copyToken(uint8_t output[kWifiSetupSessionTokenBytes]) const;

private:
    class Guard final {
    public:
        explicit Guard(const WifiSetupSession &session) : session_(session) {
            session_.lock();
        }
        ~Guard() { session_.unlock(); }
        Guard(const Guard &) = delete;
        Guard &operator=(const Guard &) = delete;
    private:
        const WifiSetupSession &session_;
    };
    void lock() const;
    void unlock() const;
    void closeLocked();
    void expireLocked(uint64_t now_ms);
    WifiSetupRequestStatus authorizeLocked(
        uint32_t client_ipv4,
        const uint8_t token[kWifiSetupSessionTokenBytes], uint64_t now_ms);
    bool submissionValid(const WifiSetupSubmission &submission) const;

    WifiSetupSessionStatus status_;
    WifiCredentialFailure failure_;
    uint8_t token_[kWifiSetupSessionTokenBytes];
    uint64_t expires_at_ms_;
    uint64_t attempt_window_started_ms_;
    uint32_t client_ipv4_;
    uint8_t attempts_;
    bool client_bound_;
#if defined(ARDUINO_ARCH_ESP32)
    mutable portMUX_TYPE mutex_ = portMUX_INITIALIZER_UNLOCKED;
#else
    mutable std::mutex mutex_;
#endif
};

} // namespace production
} // namespace rangelink
