#pragma once
#include <stddef.h>
#include <stdint.h>

namespace rangelink { namespace production {

struct WifiPowerSettings {
    bool periodic;
    uint16_t period_minutes;
    uint16_t active_seconds;
};
constexpr size_t kWifiPowerSettingsBytes = 9;
constexpr size_t kWifiPowerRequestBytes = 31;
constexpr size_t kWifiPowerReplyBytes = 32;

bool validWifiPowerSettings(const WifiPowerSettings &settings);
bool parseWifiPowerConfiguration(const uint8_t *input, size_t length,
    const uint8_t session_nonce[16], WifiPowerSettings &settings);

class WifiPowerSettingsStore {
public:
    virtual ~WifiPowerSettingsStore() {}
    virtual bool readWifiPowerSettings(uint8_t output[kWifiPowerSettingsBytes],
                                      bool &present) = 0;
    virtual bool writeWifiPowerSettings(
        const uint8_t input[kWifiPowerSettingsBytes]) = 0;
};

// Modem sleep is always enabled. Legacy periodic settings migrate on boot;
// periodic requests are rejected. The wire/storage format remains compatible.
// Repeated save-only configuration does not write flash.
class WifiPowerPolicy final {
public:
    WifiPowerPolicy();
    bool begin(WifiPowerSettingsStore &store, uint64_t now_ms);
    bool configure(const WifiPowerSettings &settings, uint64_t now_ms);
    bool active(uint64_t now_ms) const;
    bool ready() const { return store_ != nullptr; }
    const WifiPowerSettings &settings() const { return settings_; }
private:
    WifiPowerSettingsStore *store_;
    WifiPowerSettings settings_;
    bool stored_;
};

} }
