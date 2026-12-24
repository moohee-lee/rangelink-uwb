#include "test_support.h"
#include "rangelink_production/wifi_power_policy.h"
#include <string.h>
#include <initializer_list>

using namespace rangelink::production;
namespace {
class PowerStore final : public WifiPowerSettingsStore {
public:
    uint8_t bytes[kWifiPowerSettingsBytes] = {};
    bool present = false, fail_write = false, corrupt_read = false;
    unsigned writes = 0;
    bool readWifiPowerSettings(uint8_t *output, bool &exists) override {
        exists = present;
        memcpy(output, bytes, sizeof(bytes));
        if (corrupt_read) output[0] ^= 1;
        return true;
    }
    bool writeWifiPowerSettings(const uint8_t *input) override {
        ++writes;
        if (fail_write) return false;
        memcpy(bytes, input, sizeof(bytes));
        present = true;
        return true;
    }
};
}

bool testWifiPowerSaveOnlyAndLegacyMigration() {
    PowerStore store;
    WifiPowerPolicy policy;
    RL_CHECK(policy.begin(store, 1000));
    RL_CHECK(!policy.settings().periodic);
    RL_CHECK(!policy.active(UINT64_MAX));
    const WifiPowerSettings save_only = {false, 50, 60};
    RL_CHECK(policy.configure(save_only, 1000));
    RL_CHECK(store.writes == 1);
    RL_CHECK(policy.configure(save_only, 3002000));
    RL_CHECK(store.writes == 1);
    RL_CHECK(!policy.configure({true, 1, 5}, 3002000));
    RL_CHECK(store.writes == 1);
    // Existing installed boards may have a valid periodic blob from an older
    // driver. Boot must migrate it before any periodic wakeup can run.
    store.bytes[4] = 1;
    WifiPowerPolicy reboot;
    RL_CHECK(reboot.begin(store, 10));
    RL_CHECK(!reboot.settings().periodic && store.bytes[4] == 0);
    RL_CHECK(reboot.settings().period_minutes == 50);
    RL_CHECK(reboot.settings().active_seconds == 60);
    RL_CHECK(store.writes == 2);
    for (uint64_t now : {0ULL, 3000009ULL, 3000010ULL, 3060010ULL,
                         6000010ULL, 4294980000ULL, UINT64_MAX}) {
        RL_CHECK(!reboot.active(now));
    }
    WifiPowerPolicy again;
    RL_CHECK(again.begin(store, 20));
    RL_CHECK(again.configure(save_only, 30));
    RL_CHECK(store.writes == 2);
    RL_CHECK(!again.active(UINT64_MAX));
    return true;
}

bool testWifiPowerRejectsInvalidAndFailedStorage() {
    PowerStore store;
    WifiPowerPolicy policy;
    RL_CHECK(!policy.configure({false, 50, 60}, 0));
    RL_CHECK(policy.begin(store, 0));
    RL_CHECK(!policy.configure({false, 0, 60}, 0));
    RL_CHECK(!policy.configure({false, 1441, 60}, 0));
    RL_CHECK(!policy.configure({false, 50, 0}, 0));
    RL_CHECK(!policy.configure({false, 100, 3601}, 0));
    RL_CHECK(!policy.configure({true, 1, 5}, 0));
    RL_CHECK(store.writes == 0);
    store.fail_write = true;
    RL_CHECK(!policy.configure({false, 1, 5}, 0));
    RL_CHECK(policy.settings().period_minutes == 50);
    RL_CHECK(!policy.active(60000));
    store.fail_write = false;
    store.corrupt_read = true;
    RL_CHECK(!policy.configure({false, 1, 5}, 0));
    RL_CHECK(policy.settings().period_minutes == 50);
    WifiPowerPolicy bad_boot;
    RL_CHECK(!bad_boot.begin(store, 0));
    RL_CHECK(!bad_boot.active(60000));
    store.corrupt_read = false;
    RL_CHECK(bad_boot.configure({false, 50, 60}, 0));
    RL_CHECK(store.writes == 3);
    // A failed migration may leave periodic bytes in NVS, but never enables
    // wakeups in RAM. A later retry must persist and verify save-only mode.
    store.bytes[4] = 1;
    store.fail_write = true;
    WifiPowerPolicy migrate;
    RL_CHECK(!migrate.begin(store, 0));
    RL_CHECK(!migrate.settings().periodic && !migrate.active(UINT64_MAX));
    RL_CHECK(store.bytes[4] == 1);
    store.fail_write = false;
    store.corrupt_read = true;
    RL_CHECK(!migrate.configure({false, 50, 60}, 0));
    RL_CHECK(!migrate.active(UINT64_MAX));
    store.corrupt_read = false;
    RL_CHECK(migrate.configure({false, 50, 60}, 0));
    RL_CHECK(store.bytes[4] == 0 && store.writes == 6);
    RL_CHECK(migrate.configure({false, 50, 60}, UINT64_MAX));
    RL_CHECK(store.writes == 6);
    return true;
}

bool testWifiPowerConfigurationSessionAndUnits() {
    uint8_t nonce[16];
    for (size_t i = 0; i < sizeof(nonce); ++i) nonce[i] = static_cast<uint8_t>(i);
    uint8_t request[kWifiPowerRequestBytes] = {};
    memcpy(request, "RLP1AAECAwQFBgcICQoLDA0ODw", 26);
    request[26] = 1;
    request[28] = 50;
    request[30] = 60;
    WifiPowerSettings settings = {};
    RL_CHECK(parseWifiPowerConfiguration(request, sizeof(request), nonce, settings));
    RL_CHECK(settings.periodic && settings.period_minutes == 50 && settings.active_seconds == 60);
    RL_CHECK(!parseWifiPowerConfiguration(request, sizeof(request) - 1, nonce, settings));
    RL_CHECK(!parseWifiPowerConfiguration(request, sizeof(request) + 1, nonce, settings));
    RL_CHECK(!parseWifiPowerConfiguration(nullptr, sizeof(request), nonce, settings));
    nonce[0] = 1;
    RL_CHECK(!parseWifiPowerConfiguration(request, sizeof(request), nonce, settings));
    memset(nonce, 0, sizeof(nonce));
    RL_CHECK(!parseWifiPowerConfiguration(request, sizeof(request), nonce, settings));
    for (size_t i = 0; i < sizeof(nonce); ++i) nonce[i] = static_cast<uint8_t>(i);
    request[26] = 2;
    RL_CHECK(!parseWifiPowerConfiguration(request, sizeof(request), nonce, settings));
    request[26] = 1;
    request[28] = 1;
    RL_CHECK(!parseWifiPowerConfiguration(request, sizeof(request), nonce, settings));
    request[30] = 5;
    RL_CHECK(parseWifiPowerConfiguration(request, sizeof(request), nonce, settings));
    RL_CHECK(settings.period_minutes == 1 && settings.active_seconds == 5);
    return true;
}
