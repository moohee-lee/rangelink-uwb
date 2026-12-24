#include "test_support.h"

#include <string.h>

#include "rangelink_production/wifi_setup_session.h"

using namespace rangelink::production;

namespace {

WifiSetupSubmission setupSubmission(const char *ssid, const char *psk) {
    WifiSetupSubmission value = {};
    value.ssid_length = static_cast<uint8_t>(strlen(ssid));
    value.psk_length = static_cast<uint8_t>(strlen(psk));
    memcpy(value.ssid, ssid, value.ssid_length);
    memcpy(value.psk, psk, value.psk_length);
    return value;
}

} // namespace

bool testWifiSetupSessionAuthenticationAndRateLimit() {
    WifiSetupSession session;
    uint8_t token[kWifiSetupSessionTokenBytes] = {};
    uint8_t wrong[kWifiSetupSessionTokenBytes] = {};
    memset(token, 0x31, sizeof(token));
    memset(wrong, 0x41, sizeof(wrong));
    const WifiSetupSubmission submission = setupSubmission("home", "password");
    RL_CHECK(session.open(100, 120000, token));
    RL_CHECK(session.submit(0x01020304, wrong, submission, 200) ==
        WifiSetupRequestStatus::AuthenticationFailure);
    RL_CHECK(session.submit(0x01020304, token, submission, 200) ==
        WifiSetupRequestStatus::Accepted);
    session.markFailure(WifiCredentialFailure::AuthFailed);
    RL_CHECK(session.failure() == WifiCredentialFailure::AuthFailed);
    RL_CHECK(session.submit(0x05060708, token, submission, 300) ==
        WifiSetupRequestStatus::ClientMismatch);
    for (uint8_t index = 1; index < kWifiSetupMaximumAttempts; ++index) {
        RL_CHECK(session.submit(0x01020304, token, submission, 300 + index) ==
            WifiSetupRequestStatus::Accepted);
        session.markFailure(WifiCredentialFailure::NetworkUnreachable);
    }
    RL_CHECK(session.submit(0x01020304, token, submission, 400) ==
        WifiSetupRequestStatus::RateLimited);
    RL_CHECK(session.status() == WifiSetupSessionStatus::RateLimited);
    RL_CHECK(session.submit(
        0x01020304, token, submission, 100 + kWifiSetupAttemptWindowMs) ==
        WifiSetupRequestStatus::Accepted);
    session.expire(120101);
    RL_CHECK(session.status() == WifiSetupSessionStatus::Expired);
    RL_CHECK(session.authorize(0x01020304, token, 120101) ==
        WifiSetupRequestStatus::WindowClosed);
    RL_CHECK(session.open(200000, 120000, token));
    uint8_t returned_token[kWifiSetupSessionTokenBytes] = {};
    RL_CHECK(session.claimClient(0x01020304, 200001, returned_token) ==
        WifiSetupRequestStatus::Accepted);
    RL_CHECK(memcmp(returned_token, token, sizeof(token)) == 0);
    RL_CHECK(session.submit(0x01020304, token, submission, 200002) ==
        WifiSetupRequestStatus::Accepted);
    session.markFailure(WifiCredentialFailure::StorageError);
    WifiSetupSessionSnapshot status = {};
    RL_CHECK(session.readStatus(0x01020304, token, 200003, status) ==
        WifiSetupRequestStatus::Accepted);
    RL_CHECK(status.status == WifiSetupSessionStatus::Failed &&
        status.failure == WifiCredentialFailure::StorageError);
    RL_CHECK(session.submit(0x01020304, token, submission, 200004) ==
        WifiSetupRequestStatus::Busy);
    RL_CHECK(session.readStatus(0x01020304, wrong, 200005, status) ==
        WifiSetupRequestStatus::AuthenticationFailure);
    RL_CHECK(status.status == WifiSetupSessionStatus::Closed);
    return true;
}
