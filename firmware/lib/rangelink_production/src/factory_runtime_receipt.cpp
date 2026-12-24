#include "rangelink_production/factory_runtime_receipt.h"

#include <string.h>

namespace rangelink {
namespace production {
namespace {

bool allZero(const uint8_t *value, size_t length) {
    uint8_t combined = 0;
    for (size_t index = 0; index < length; ++index) {
        combined = static_cast<uint8_t>(combined | value[index]);
    }
    return combined == 0;
}

bool digit(char value) { return value >= '0' && value <= '9'; }

bool canonicalUtcSeconds(const char value[21]) {
    if (value[20] != '\0' || value[4] != '-' || value[7] != '-' ||
        value[10] != 'T' || value[13] != ':' || value[16] != ':' ||
        value[19] != 'Z') {
        return false;
    }
    for (size_t index = 0; index < 20; ++index) {
        if (index == 4 || index == 7 || index == 10 || index == 13 ||
            index == 16 || index == 19) {
            continue;
        }
        if (!digit(value[index])) {
            return false;
        }
    }
    const unsigned year = static_cast<unsigned>(value[0] - '0') * 1000U +
                          static_cast<unsigned>(value[1] - '0') * 100U +
                          static_cast<unsigned>(value[2] - '0') * 10U +
                          static_cast<unsigned>(value[3] - '0');
    const unsigned month = static_cast<unsigned>(value[5] - '0') * 10U +
                           static_cast<unsigned>(value[6] - '0');
    const unsigned day = static_cast<unsigned>(value[8] - '0') * 10U +
                         static_cast<unsigned>(value[9] - '0');
    const unsigned hour = static_cast<unsigned>(value[11] - '0') * 10U +
                          static_cast<unsigned>(value[12] - '0');
    const unsigned minute = static_cast<unsigned>(value[14] - '0') * 10U +
                            static_cast<unsigned>(value[15] - '0');
    const unsigned second = static_cast<unsigned>(value[17] - '0') * 10U +
                            static_cast<unsigned>(value[18] - '0');
    static const unsigned days_per_month[] = {
        31U, 28U, 31U, 30U, 31U, 30U, 31U, 31U, 30U, 31U, 30U, 31U};
    if (year == 0U || month < 1U || month > 12U || day < 1U ||
        hour > 23U || minute > 59U || second > 59U) {
        return false;
    }
    unsigned maximum_day = days_per_month[month - 1U];
    const bool leap = (year % 4U == 0U && year % 100U != 0U) ||
                      year % 400U == 0U;
    if (month == 2U && leap) {
        maximum_day = 29U;
    }
    return day <= maximum_day;
}

class Writer {
public:
    Writer(uint8_t *output, size_t capacity)
        : output_(output), capacity_(capacity), length_(0), ok_(true) {}

    void text(const char *value) {
        if (value == nullptr) {
            ok_ = false;
            return;
        }
        const size_t count = strlen(value);
        bytes(reinterpret_cast<const uint8_t *>(value), count);
    }

    void bytes(const uint8_t *value, size_t count) {
        if (!ok_ || value == nullptr || count > capacity_ - length_) {
            ok_ = false;
            return;
        }
        memcpy(output_ + length_, value, count);
        length_ += count;
    }

    void hex(const uint8_t *value, size_t count) {
        static const char alphabet[] = "0123456789abcdef";
        if (!ok_ || value == nullptr || count > (capacity_ - length_) / 2U) {
            ok_ = false;
            return;
        }
        for (size_t index = 0; index < count; ++index) {
            output_[length_++] = static_cast<uint8_t>(alphabet[value[index] >> 4U]);
            output_[length_++] = static_cast<uint8_t>(alphabet[value[index] & 0x0FU]);
        }
    }

    void uint32(uint32_t value) {
        uint64(value);
    }

    void uint64(uint64_t value) {
        char reversed[20] = {};
        size_t count = 0;
        do {
            reversed[count++] = static_cast<char>('0' + (value % 10U));
            value /= 10U;
        } while (value != 0U && count < sizeof(reversed));
        if (count > capacity_ - length_) {
            ok_ = false;
            return;
        }
        while (count > 0) {
            output_[length_++] = static_cast<uint8_t>(reversed[--count]);
        }
    }

    bool ok() const { return ok_; }
    size_t length() const { return length_; }

private:
    uint8_t *output_;
    size_t capacity_;
    size_t length_;
    bool ok_;
};

} // namespace

FactoryRuntimeReceiptStatus validateFactoryRuntimeReceipt(
    const FactoryRuntimeReceiptInput &input
) {
    if (allZero(input.board_id, sizeof(input.board_id)) ||
        allZero(input.boot_nonce, sizeof(input.boot_nonce)) ||
        allZero(input.ceremony_id, sizeof(input.ceremony_id)) ||
        allZero(input.challenge_nonce, sizeof(input.challenge_nonce)) ||
        allZero(input.release_json_sha256, sizeof(input.release_json_sha256)) ||
        allZero(input.running_image_sha256, sizeof(input.running_image_sha256)) ||
        allZero(input.runtime_transcript_sha256,
                sizeof(input.runtime_transcript_sha256))) {
        return FactoryRuntimeReceiptStatus::InvalidIdentity;
    }
    if (!canonicalUtcSeconds(input.observed_at_utc)) {
        return FactoryRuntimeReceiptStatus::InvalidTime;
    }
    if (input.running_secure_version == 0U ||
        input.running_secure_version > 32U ||
        input.hardware_secure_floor != input.running_secure_version ||
        input.persistent_minimum_secure_version !=
            input.running_secure_version ||
        input.persistent_installed_software_version == 0U ||
        input.boot_counter == 0U ||
        input.running_ota_state != FactoryRuntimeOtaState::Valid) {
        return FactoryRuntimeReceiptStatus::InvalidSecureVersion;
    }
    if (input.hardware_security_flags != kFactoryRuntimeAllSecurityFlags ||
        !input.offline_health_passed) {
        return FactoryRuntimeReceiptStatus::IncompleteHardwareSecurity;
    }
    return FactoryRuntimeReceiptStatus::Ok;
}

FactoryRuntimeReceiptStatus encodeFactoryRuntimeReceiptTbs(
    const FactoryRuntimeReceiptInput &input,
    uint8_t *output,
    size_t output_capacity,
    size_t &output_length
) {
    output_length = 0;
    if (output == nullptr) {
        return FactoryRuntimeReceiptStatus::InvalidArgument;
    }
    const FactoryRuntimeReceiptStatus validation =
        validateFactoryRuntimeReceipt(input);
    if (validation != FactoryRuntimeReceiptStatus::Ok) {
        return validation;
    }
    if (output_capacity > kFactoryRuntimeReceiptTbsMaximumBytes) {
        output_capacity = kFactoryRuntimeReceiptTbsMaximumBytes;
    }
    Writer writer(output, output_capacity);
    writer.text("{\"boardIdHex\":\"");
    writer.hex(input.board_id, sizeof(input.board_id));
    writer.text("\",\"bootCounter\":");
    writer.uint64(input.boot_counter);
    writer.text(",\"bootNonceHex\":\"");
    writer.hex(input.boot_nonce, sizeof(input.boot_nonce));
    writer.text("\",\"ceremonyIdHex\":\"");
    writer.hex(input.ceremony_id, sizeof(input.ceremony_id));
    writer.text("\",\"challengeNonceHex\":\"");
    writer.hex(input.challenge_nonce, sizeof(input.challenge_nonce));
    writer.text("\",\"hardwareSecureFloor\":");
    writer.uint32(input.hardware_secure_floor);
    writer.text(",\"hardwareSecurity\":{");
    writer.text("\"downloadCacheDisabled\":true,");
    writer.text("\"downloadDecryptDisabled\":true,");
    writer.text("\"downloadEncryptDisabled\":true,");
    writer.text("\"flashEncryptionEnabled\":true,");
    writer.text("\"flashEncryptionReleaseConfigurationValid\":true,");
    writer.text("\"flashEncryptionReleaseMode\":true,");
    writer.text("\"jtagDisabled\":true,");
    writer.text("\"nvsKeysLoaded\":true,");
    writer.text("\"nvsKeysPartitionPresent\":true,");
    writer.text("\"otaNamespaceOpen\":true,");
    writer.text("\"protectedStateInitialized\":true,");
    writer.text("\"protectedStatePartitionPresent\":true,");
    writer.text("\"secureBootEnabled\":true,");
    writer.text("\"secureBootReleaseConfigurationValid\":true,");
    writer.text("\"state5NamespaceOpen\":true,");
    writer.text("\"stateNamespaceOpen\":true,");
    writer.text("\"uartRomDownloadDisabled\":true},");
    writer.text("\"observedAtUtc\":\"");
    writer.bytes(reinterpret_cast<const uint8_t *>(input.observed_at_utc), 20);
    writer.text("\",\"offlineHealthPassed\":true,");
    writer.text("\"persistentInstalledSoftwareVersion\":");
    writer.uint64(input.persistent_installed_software_version);
    writer.text(",\"persistentMinimumSecureVersion\":");
    writer.uint32(input.persistent_minimum_secure_version);
    writer.text(",");
    writer.text("\"receiptDomain\":\"");
    writer.text(kFactoryRuntimeReceiptSignatureDomain);
    writer.text("\",\"releaseJsonSha256\":\"");
    writer.hex(input.release_json_sha256, sizeof(input.release_json_sha256));
    writer.text("\",\"result\":\"passed\",\"runningImageSha256\":\"");
    writer.hex(input.running_image_sha256, sizeof(input.running_image_sha256));
    writer.text("\",\"runningOtaState\":\"VALID\",\"runningSecureVersion\":");
    writer.uint32(input.running_secure_version);
    writer.text(",\"runtimeTranscriptSha256\":\"");
    writer.hex(input.runtime_transcript_sha256,
               sizeof(input.runtime_transcript_sha256));
    writer.text("\"}\n");
    if (!writer.ok()) {
        return FactoryRuntimeReceiptStatus::ResourceLimit;
    }
    output_length = writer.length();
    return FactoryRuntimeReceiptStatus::Ok;
}

} // namespace production
} // namespace rangelink
