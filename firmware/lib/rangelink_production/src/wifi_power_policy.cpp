#include "rangelink_production/wifi_power_policy.h"
#include "rangelink_production/lan_protocol.h"
#include "rangelink_production/crypto_provider.h"
#include <string.h>

namespace rangelink { namespace production {
namespace {
uint16_t read16(const uint8_t *input) {
    return static_cast<uint16_t>((static_cast<uint16_t>(input[0]) << 8) | input[1]);
}
bool decode(const uint8_t *input, WifiPowerSettings &settings) {
    if (input[0] > 1) return false;
    const WifiPowerSettings candidate = {input[0] == 1, read16(input + 1), read16(input + 3)};
    if (!validWifiPowerSettings(candidate)) return false;
    settings = candidate;
    return true;
}
void encode(const WifiPowerSettings &settings, uint8_t output[kWifiPowerSettingsBytes]) {
    memcpy(output, "RLP1", 4);
    output[4] = settings.periodic ? 1 : 0;
    output[5] = static_cast<uint8_t>(settings.period_minutes >> 8);
    output[6] = static_cast<uint8_t>(settings.period_minutes);
    output[7] = static_cast<uint8_t>(settings.active_seconds >> 8);
    output[8] = static_cast<uint8_t>(settings.active_seconds);
}
bool same(const WifiPowerSettings &a, const WifiPowerSettings &b) {
    return a.periodic == b.periodic && a.period_minutes == b.period_minutes &&
        a.active_seconds == b.active_seconds;
}
}

bool validWifiPowerSettings(const WifiPowerSettings &s) {
    return s.period_minutes >= 1 && s.period_minutes <= 1440 &&
        s.active_seconds >= 1 && s.active_seconds <= 3600 &&
        (!s.periodic || s.active_seconds < static_cast<uint32_t>(s.period_minutes) * 60U);
}

bool parseWifiPowerConfiguration(const uint8_t *input, size_t length,
    const uint8_t session_nonce[16], WifiPowerSettings &settings) {
    if (input == nullptr || session_nonce == nullptr || length != kWifiPowerRequestBytes ||
        memcmp(input, "RLP1", 4) != 0) return false;
    char encoded[23] = {};
    size_t size = 0;
    uint8_t nonzero = 0;
    for (size_t i = 0; i < 16; ++i) nonzero |= session_nonce[i];
    if (nonzero == 0 || encodeBase64UrlExact(session_nonce, 16, encoded,
            sizeof(encoded), size) != LanStatus::Ok || size != 22 ||
        !CryptoProvider::constantTimeEqual(input + 4,
            reinterpret_cast<const uint8_t *>(encoded), 22)) return false;
    return decode(input + 26, settings);
}

WifiPowerPolicy::WifiPowerPolicy()
    : store_(nullptr), settings_{false, 50, 60}, stored_(false) {}

bool WifiPowerPolicy::begin(WifiPowerSettingsStore &store, uint64_t now_ms) {
    store_ = &store;
    settings_ = {false, 50, 60};
    stored_ = false;
    uint8_t bytes[kWifiPowerSettingsBytes] = {};
    bool present = false;
    if (!store.readWifiPowerSettings(bytes, present)) return false;
    if (!present) return true;
    WifiPowerSettings saved = {};
    if (memcmp(bytes, "RLP1", 4) != 0 || !decode(bytes + 4, saved)) return false;
    // Never activate the old periodic policy, even if migration cannot commit.
    settings_ = saved;
    settings_.periodic = false;
    stored_ = !saved.periodic;
    return stored_ || configure(settings_, now_ms);
}

bool WifiPowerPolicy::configure(const WifiPowerSettings &settings, uint64_t) {
    if (store_ == nullptr || settings.periodic || !validWifiPowerSettings(settings)) return false;
    const bool unchanged = same(settings, settings_);
    if (unchanged && stored_) return true;
    uint8_t bytes[kWifiPowerSettingsBytes] = {};
    uint8_t readback[kWifiPowerSettingsBytes] = {};
    bool present = false;
    encode(settings, bytes);
    if (!store_->writeWifiPowerSettings(bytes) ||
        !store_->readWifiPowerSettings(readback, present) || !present ||
        memcmp(bytes, readback, sizeof(bytes)) != 0) return false;
    settings_ = settings;
    stored_ = true;
    return true;
}

bool WifiPowerPolicy::active(uint64_t) const {
    return false;
}
} }
