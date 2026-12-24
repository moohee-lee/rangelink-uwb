#include "rangelink_production/wifi_setup_session.h"

#include <string.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool nonzero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate != 0;
}

} // namespace

WifiSetupSession::WifiSetupSession()
    : status_(WifiSetupSessionStatus::Closed),
      failure_(WifiCredentialFailure::None),
      token_{},
      expires_at_ms_(0),
      attempt_window_started_ms_(0),
      client_ipv4_(0),
      attempts_(0),
      client_bound_(false) {}

WifiSetupSession::~WifiSetupSession() { close(); }

void WifiSetupSession::lock() const {
#if defined(ARDUINO_ARCH_ESP32)
    portENTER_CRITICAL(&mutex_);
#else
    mutex_.lock();
#endif
}

void WifiSetupSession::unlock() const {
#if defined(ARDUINO_ARCH_ESP32)
    portEXIT_CRITICAL(&mutex_);
#else
    mutex_.unlock();
#endif
}

bool WifiSetupSession::open(
    uint64_t now_ms,
    uint64_t duration_ms,
    const uint8_t token[kWifiSetupSessionTokenBytes]
) {
    Guard guard(*this);
    if (token == nullptr || duration_ms == 0 ||
        duration_ms > UINT64_C(120000) || !nonzero(token, sizeof(token_))) {
        return false;
    }
    closeLocked();
    expires_at_ms_ = core::saturatingAddMilliseconds(now_ms, duration_ms);
    if (expires_at_ms_ <= now_ms) return false;
    memcpy(token_, token, sizeof(token_));
    attempt_window_started_ms_ = now_ms;
    status_ = WifiSetupSessionStatus::Open;
    return true;
}

WifiSetupRequestStatus WifiSetupSession::claimClient(
    uint32_t client_ipv4,
    uint64_t now_ms,
    uint8_t *session_token
) {
    Guard guard(*this);
    if (session_token != nullptr) memset(session_token, 0, sizeof(token_));
    expireLocked(now_ms);
    if (status_ == WifiSetupSessionStatus::Closed ||
        status_ == WifiSetupSessionStatus::Expired) {
        return WifiSetupRequestStatus::WindowClosed;
    }
    if (client_ipv4 == 0) return WifiSetupRequestStatus::InvalidArgument;
    if (client_bound_ && client_ipv4_ != client_ipv4) {
        return WifiSetupRequestStatus::ClientMismatch;
    }
    if (!client_bound_) {
        client_ipv4_ = client_ipv4;
        client_bound_ = true;
    }
    if (session_token != nullptr) memcpy(session_token, token_, sizeof(token_));
    return WifiSetupRequestStatus::Accepted;
}

WifiSetupRequestStatus WifiSetupSession::authorize(
    uint32_t client_ipv4,
    const uint8_t token[kWifiSetupSessionTokenBytes],
    uint64_t now_ms
) {
    Guard guard(*this);
    return authorizeLocked(client_ipv4, token, now_ms);
}

WifiSetupRequestStatus WifiSetupSession::authorizeLocked(
    uint32_t client_ipv4,
    const uint8_t token[kWifiSetupSessionTokenBytes], uint64_t now_ms
) {
    expireLocked(now_ms);
    if (status_ == WifiSetupSessionStatus::Closed ||
        status_ == WifiSetupSessionStatus::Expired) {
        return WifiSetupRequestStatus::WindowClosed;
    }
    if (client_ipv4 == 0 || token == nullptr) {
        return WifiSetupRequestStatus::InvalidArgument;
    }
    if (!CryptoProvider::constantTimeEqual(token_, token, sizeof(token_))) {
        return WifiSetupRequestStatus::AuthenticationFailure;
    }
    if (client_bound_ && client_ipv4_ != client_ipv4) {
        return WifiSetupRequestStatus::ClientMismatch;
    }
    if (!client_bound_) {
        client_ipv4_ = client_ipv4;
        client_bound_ = true;
    }
    return WifiSetupRequestStatus::Accepted;
}

bool WifiSetupSession::submissionValid(
    const WifiSetupSubmission &submission
) const {
    if (submission.ssid_length == 0 ||
        submission.ssid_length > sizeof(submission.ssid) ||
        submission.psk_length > sizeof(submission.psk) ||
        !nonzero(submission.ssid, submission.ssid_length)) return false;
    for (size_t index = submission.ssid_length; index < sizeof(submission.ssid);
         ++index) if (submission.ssid[index] != 0) return false;
    for (size_t index = submission.psk_length; index < sizeof(submission.psk);
         ++index) if (submission.psk[index] != 0) return false;
    return true;
}

WifiSetupRequestStatus WifiSetupSession::submit(
    uint32_t client_ipv4,
    const uint8_t token[kWifiSetupSessionTokenBytes],
    const WifiSetupSubmission &submission,
    uint64_t now_ms
) {
    Guard guard(*this);
    const WifiSetupRequestStatus authorized = authorizeLocked(
        client_ipv4, token, now_ms);
    if (authorized != WifiSetupRequestStatus::Accepted) return authorized;
    if (!submissionValid(submission)) {
        return WifiSetupRequestStatus::InvalidArgument;
    }
    if (status_ == WifiSetupSessionStatus::Connecting ||
        status_ == WifiSetupSessionStatus::Connected ||
        (status_ == WifiSetupSessionStatus::Failed &&
         failure_ == WifiCredentialFailure::StorageError)) {
        return WifiSetupRequestStatus::Busy;
    }
    if (now_ms - attempt_window_started_ms_ >= kWifiSetupAttemptWindowMs) {
        attempt_window_started_ms_ = now_ms;
        attempts_ = 0;
    }
    if (attempts_ >= kWifiSetupMaximumAttempts) {
        status_ = WifiSetupSessionStatus::RateLimited;
        return WifiSetupRequestStatus::RateLimited;
    }
    ++attempts_;
    failure_ = WifiCredentialFailure::None;
    status_ = WifiSetupSessionStatus::Connecting;
    return WifiSetupRequestStatus::Accepted;
}

WifiSetupRequestStatus WifiSetupSession::readStatus(
    uint32_t client_ipv4,
    const uint8_t token[kWifiSetupSessionTokenBytes],
    uint64_t now_ms, WifiSetupSessionSnapshot &output
) {
    Guard guard(*this);
    output = {WifiSetupSessionStatus::Closed, WifiCredentialFailure::None};
    const WifiSetupRequestStatus result = authorizeLocked(client_ipv4, token, now_ms);
    if (result == WifiSetupRequestStatus::Accepted) output = {status_, failure_};
    return result;
}

void WifiSetupSession::markConnecting() {
    Guard guard(*this);
    if (status_ == WifiSetupSessionStatus::Open ||
        status_ == WifiSetupSessionStatus::Failed) {
        status_ = WifiSetupSessionStatus::Connecting;
        failure_ = WifiCredentialFailure::None;
    }
}

void WifiSetupSession::markFailure(WifiCredentialFailure failure) {
    Guard guard(*this);
    if (status_ != WifiSetupSessionStatus::Connecting ||
        failure == WifiCredentialFailure::None) return;
    failure_ = failure;
    status_ = WifiSetupSessionStatus::Failed;
}

void WifiSetupSession::markConnected() {
    Guard guard(*this);
    if (status_ == WifiSetupSessionStatus::Connecting) {
        failure_ = WifiCredentialFailure::None;
        status_ = WifiSetupSessionStatus::Connected;
    }
}

void WifiSetupSession::expire(uint64_t now_ms) {
    Guard guard(*this);
    expireLocked(now_ms);
}

void WifiSetupSession::expireLocked(uint64_t now_ms) {
    if (status_ != WifiSetupSessionStatus::Closed && now_ms > expires_at_ms_) {
        CryptoProvider::secureZero(token_, sizeof(token_));
        status_ = WifiSetupSessionStatus::Expired;
        failure_ = WifiCredentialFailure::None;
        client_ipv4_ = 0;
        client_bound_ = false;
    }
}

void WifiSetupSession::close() {
    Guard guard(*this);
    closeLocked();
}

void WifiSetupSession::closeLocked() {
    CryptoProvider::secureZero(token_, sizeof(token_));
    status_ = WifiSetupSessionStatus::Closed;
    failure_ = WifiCredentialFailure::None;
    expires_at_ms_ = 0;
    attempt_window_started_ms_ = 0;
    client_ipv4_ = 0;
    attempts_ = 0;
    client_bound_ = false;
}

WifiSetupSessionStatus WifiSetupSession::status() const {
    Guard guard(*this);
    return status_;
}
WifiCredentialFailure WifiSetupSession::failure() const {
    Guard guard(*this);
    return failure_;
}
bool WifiSetupSession::active(uint64_t now_ms) const {
    Guard guard(*this);
    return status_ != WifiSetupSessionStatus::Closed &&
        status_ != WifiSetupSessionStatus::Expired && now_ms <= expires_at_ms_;
}
void WifiSetupSession::copyToken(
    uint8_t output[kWifiSetupSessionTokenBytes]
) const {
    Guard guard(*this);
    if (output != nullptr) memcpy(output, token_, sizeof(token_));
}

} // namespace production
} // namespace rangelink
