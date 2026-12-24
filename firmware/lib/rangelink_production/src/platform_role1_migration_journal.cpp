#include "rangelink_production/platform_role1_migration_journal.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <nvs.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/platform_security.h"

namespace rangelink {
namespace production {
namespace {

constexpr char kProtectedPartition[] = "rangelink";
constexpr char kProtectedNamespace[] = "state5";
constexpr char kTransportJournalKeys[2][8] = {"r1mj_a", "r1mj_b"};

} // namespace

EspRole1MigrationTransportJournalBlobStore::
EspRole1MigrationTransportJournalBlobStore(
    EspProtectedNvsStore &protected_store
) : protected_store_(protected_store), handle_(0) {}

EspRole1MigrationTransportJournalBlobStore::
~EspRole1MigrationTransportJournalBlobStore() {
    end();
}

bool EspRole1MigrationTransportJournalBlobStore::begin() {
    end();
    if (!protected_store_.ready()) return false;
    nvs_handle_t opened = 0;
    const esp_err_t status = nvs_open_from_partition(
        kProtectedPartition, kProtectedNamespace, NVS_READWRITE, &opened);
    if (status != ESP_OK || opened == 0) {
        if (opened != 0) nvs_close(opened);
        return false;
    }
    handle_ = static_cast<uint32_t>(opened);
    return true;
}

void EspRole1MigrationTransportJournalBlobStore::end() {
    if (handle_ == 0) return;
    nvs_close(static_cast<nvs_handle_t>(handle_));
    handle_ = 0;
}

bool EspRole1MigrationTransportJournalBlobStore::ready() const {
    return handle_ != 0 && protected_store_.ready();
}

bool EspRole1MigrationTransportJournalBlobStore::
readRole1MigrationTransportSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (!ready() || slot > 1U || output == nullptr ||
        capacity < kRole1MigrationTransportJournalEncodedBytes) {
        if (output != nullptr && capacity != 0) {
            CryptoProvider::secureZero(output, capacity);
        }
        return false;
    }
    const nvs_handle_t handle = static_cast<nvs_handle_t>(handle_);
    size_t required = 0;
    esp_err_t status = nvs_get_blob(
        handle, kTransportJournalKeys[slot], nullptr, &required);
    if (status == ESP_ERR_NVS_NOT_FOUND) return true;
    if (status != ESP_OK ||
        required > kRole1MigrationTransportJournalEncodedBytes ||
        required > capacity) {
        CryptoProvider::secureZero(output, capacity);
        return false;
    }
    status = nvs_get_blob(
        handle, kTransportJournalKeys[slot], output, &required);
    if (status != ESP_OK) {
        CryptoProvider::secureZero(output, capacity);
        return false;
    }
    length = required;
    return true;
}

bool EspRole1MigrationTransportJournalBlobStore::
writeRole1MigrationTransportSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1U || input == nullptr ||
        length != kRole1MigrationTransportJournalEncodedBytes) {
        return false;
    }
    const nvs_handle_t handle = static_cast<nvs_handle_t>(handle_);
    return nvs_set_blob(
               handle, kTransportJournalKeys[slot], input, length) ==
            ESP_OK &&
        nvs_commit(handle) == ESP_OK;
}

} // namespace production
} // namespace rangelink

#endif
