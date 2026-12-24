#include "rangelink_production/failure_journal.h"

#if defined(ARDUINO) && defined(RANGELINK_INTEGRATION)
#include <Arduino.h>
#include <atomic>
#include <esp_attr.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <nvs.h>
#include <string.h>

namespace rangelink {
namespace production {
namespace diagnostic {
namespace {
constexpr char kNamespace[] = "rl_diag";
constexpr char kBootKey[] = "boot_v1";
constexpr char kFaultKey[] = "fault_v1";
RTC_NOINIT_ATTR Snapshot retained[2];
uint32_t boot_sequence = 0;
uint64_t last_sample_ms = 0;
uint64_t last_fault_saved_ms = 0;
unsigned retained_slot = 0;
bool storage_ready = false;
bool fault_saved = false;
std::atomic<uint32_t> heartbeat_ms{0};
std::atomic<int32_t> read_error{0};
std::atomic<int32_t> write_error{0};
std::atomic<uint32_t> allocation_bytes{0};
std::atomic<uint32_t> allocation_caps{0};
std::atomic<uint32_t> restart_reason{0};
std::atomic<uint32_t> fault_revision{0};
std::atomic<uint32_t> fault_flags{0};
uint32_t saved_revision = 0;
char command[32] = {};
size_t command_size = 0;
bool command_overflow = false;

void reportError(esp_err_t code) {
    Serial.printf("[RANGELINK][DIAG] storage error=%ld\n", static_cast<long>(code));
}

Snapshot sample() {
    Snapshot value = {};
    value.boot = boot_sequence;
    value.uptime_ms = static_cast<uint64_t>(esp_timer_get_time()) / 1000U;
    value.heartbeat_ms = heartbeat_ms.load(std::memory_order_relaxed);
    value.free_internal = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    value.largest_internal = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    value.minimum_internal = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    value.tls_read = read_error.load(std::memory_order_relaxed);
    value.tls_write = write_error.load(std::memory_order_relaxed);
    value.allocation_bytes = allocation_bytes.load(std::memory_order_relaxed);
    value.allocation_caps = allocation_caps.load(std::memory_order_relaxed);
    value.planned_restart = restart_reason.load(std::memory_order_relaxed);
    value.fault_flags = fault_flags.load(std::memory_order_relaxed);
    seal(value);
    return value;
}

void printSnapshot(const char *kind, const Snapshot &value) {
    Serial.printf("[RANGELINK][DIAG] %s boot=%lu uptime=%llu hb=%lu free=%lu largest=%lu minimum=%lu read=%ld write=%ld alloc=%lu caps=%lu planned=%lu flags=%lu\n",
        kind, static_cast<unsigned long>(value.boot),
        static_cast<unsigned long long>(value.uptime_ms),
        static_cast<unsigned long>(value.heartbeat_ms),
        static_cast<unsigned long>(value.free_internal),
        static_cast<unsigned long>(value.largest_internal),
        static_cast<unsigned long>(value.minimum_internal),
        static_cast<long>(value.tls_read), static_cast<long>(value.tls_write),
        static_cast<unsigned long>(value.allocation_bytes),
        static_cast<unsigned long>(value.allocation_caps),
        static_cast<unsigned long>(value.planned_restart),
        static_cast<unsigned long>(value.fault_flags));
}

void printRecord(const char *kind, const BootRecord &value) {
    Serial.printf("[RANGELINK][DIAG] %s seq=%lu reset=%lu previous=%lu\n", kind,
        static_cast<unsigned long>(value.sequence),
        static_cast<unsigned long>(value.reset_reason),
        static_cast<unsigned long>(value.previous_valid));
    if (value.previous_valid) printSnapshot("previous", value.previous);
}

esp_err_t readJournal(nvs_handle_t handle, Journal &journal, bool create) {
    size_t length = sizeof(journal);
    const esp_err_t result = nvs_get_blob(handle, kBootKey, &journal, &length);
    if (result == ESP_ERR_NVS_NOT_FOUND && create) {
        initialize(journal);
        return ESP_OK;
    }
    if (result != ESP_OK) return result;
    return length == sizeof(journal) && valid(journal) ? ESP_OK : ESP_ERR_INVALID_CRC;
}

void dump() {
    nvs_handle_t handle = 0;
    esp_err_t result = nvs_open(kNamespace, NVS_READONLY, &handle);
    if (result != ESP_OK) { reportError(result); return; }
    Journal journal = {};
    result = readJournal(handle, journal, false);
    if (result == ESP_OK) {
        for (size_t index = 0; index < journal.count; ++index) {
            printRecord("boot", journal.rows[index]);
        }
        if (journal.last_abnormal.sequence) printRecord("abnormal", journal.last_abnormal);
    } else {
        reportError(result);
    }
    Snapshot fault = {};
    size_t length = sizeof(fault);
    const esp_err_t fault_result = nvs_get_blob(handle, kFaultKey, &fault, &length);
    if (fault_result == ESP_OK && length == sizeof(fault) && valid(fault, fault.boot)) {
        printSnapshot("fault", fault);
    } else if (fault_result != ESP_ERR_NVS_NOT_FOUND) {
        reportError(fault_result == ESP_OK ? ESP_ERR_INVALID_CRC : fault_result);
    }
    nvs_close(handle);
    printSnapshot("current", sample());
    Serial.printf("[RANGELINK][DIAG] end boot=%lu\n", static_cast<unsigned long>(boot_sequence));
}
}  // namespace

void begin() {
    static_assert(ESP_RST_PANIC == 4 && ESP_RST_INT_WDT == 5 &&
                  ESP_RST_TASK_WDT == 6 && ESP_RST_WDT == 7 && ESP_RST_BROWNOUT == 9,
                  "reset reason journal mapping changed");
    nvs_handle_t handle = 0;
    esp_err_t result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result != ESP_OK) { reportError(result); return; }
    Journal journal = {};
    result = readJournal(handle, journal, true);
    if (result == ESP_OK) {
        const Snapshot *previous = nullptr;
        for (unsigned index = 0; index < 2; ++index) {
            if (valid(retained[index], journal.sequence) &&
                (!previous || retained[index].uptime_ms > previous->uptime_ms)) {
                previous = &retained[index];
            }
        }
        if (!append(journal, static_cast<uint32_t>(esp_reset_reason()), previous)) {
            result = ESP_ERR_INVALID_STATE;
        } else {
            result = nvs_set_blob(handle, kBootKey, &journal, sizeof(journal));
            if (result == ESP_OK) result = nvs_commit(handle);
            if (result == ESP_OK) {
                Journal readback = {};
                result = readJournal(handle, readback, false);
                if (result == ESP_OK && memcmp(&journal, &readback, sizeof(journal)) != 0) {
                    result = ESP_ERR_INVALID_CRC;
                }
            }
            if (result == ESP_OK) {
                boot_sequence = journal.sequence;
                storage_ready = true;
                printRecord("boot", journal.rows[journal.count - 1U]);
            }
        }
    }
    nvs_close(handle);
    if (result != ESP_OK) reportError(result);
    retained[0] = sample();
    retained[1] = retained[0];
}

void poll() {
    // Bound UART work. There are no destructive/debug-reset commands.
    for (unsigned count = 0; count < 32 && Serial.available() > 0; ++count) {
        const char value = static_cast<char>(Serial.read());
        if (value == '\n') {
            command[command_size] = '\0';
            if (!command_overflow && strcmp(command, "RL_DIAG_DUMP") == 0) dump();
            command_size = 0;
            command_overflow = false;
        } else if (value != '\r') {
            if (command_size + 1U < sizeof(command)) command[command_size++] = value;
            else command_overflow = true;
        }
    }
    const uint64_t now = static_cast<uint64_t>(esp_timer_get_time()) / 1000U;
    const uint32_t revision = fault_revision.load(std::memory_order_relaxed);
    const bool pending = revision != saved_revision;
    const bool save_due = pending && (!fault_saved || now - last_fault_saved_ms >= 60000U);
    if (now - last_sample_ms < 5000U && !save_due) return;
    Snapshot value = sample();
    last_sample_ms = now;
    retained_slot ^= 1U;
    retained[retained_slot] = value;
    __sync_synchronize();
    // Healthy operation writes only RTC RAM. Flash writes happen on boot or
    // after an I/O/allocation failure, at most once per minute during retries.
    if (!storage_ready || !save_due) return;
    nvs_handle_t handle = 0;
    esp_err_t result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_blob(handle, kFaultKey, &value, sizeof(value));
        if (result == ESP_OK) result = nvs_commit(handle);
        nvs_close(handle);
    }
    fault_saved = true;
    last_fault_saved_ms = now;
    if (result == ESP_OK) saved_revision = revision;
    else reportError(result);
}

void heartbeat(uint32_t now_ms) { heartbeat_ms.store(now_ms, std::memory_order_relaxed); }
void tlsFailure(bool reading, int32_t code) {
    (reading ? read_error : write_error).store(code, std::memory_order_relaxed);
    fault_flags.fetch_or(reading ? 1U : 2U, std::memory_order_relaxed);
    fault_revision.fetch_add(1, std::memory_order_relaxed);
}
void allocationFailure(uint32_t bytes, uint32_t caps) {
    allocation_bytes.store(bytes, std::memory_order_relaxed);
    allocation_caps.store(caps, std::memory_order_relaxed);
    fault_flags.fetch_or(4U, std::memory_order_relaxed);
    fault_revision.fetch_add(1, std::memory_order_relaxed);
}
void plannedRestart(uint32_t reason) {
    restart_reason.store(reason, std::memory_order_relaxed);
    retained_slot ^= 1U;
    retained[retained_slot] = sample();
    __sync_synchronize();
}
}  // namespace diagnostic
}  // namespace production
}  // namespace rangelink
#endif
