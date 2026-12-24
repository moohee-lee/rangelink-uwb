#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <string>

#include "rangelink_production/factory_runtime_receipt.h"

using namespace rangelink::production;

#define CHECK(expression)                                                        \
    do {                                                                         \
        if (!(expression)) {                                                     \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,           \
                    __LINE__, #expression);                                      \
            return false;                                                        \
        }                                                                        \
    } while (false)

namespace {

void fill(uint8_t *output, size_t length, uint8_t value) {
    memset(output, value, length);
}

FactoryRuntimeReceiptInput fixture() {
    FactoryRuntimeReceiptInput input = {};
    fill(input.board_id, sizeof(input.board_id), 0x11);
    fill(input.boot_nonce, sizeof(input.boot_nonce), 0x77);
    fill(input.ceremony_id, sizeof(input.ceremony_id), 0x22);
    fill(input.challenge_nonce, sizeof(input.challenge_nonce), 0x33);
    fill(input.release_json_sha256, sizeof(input.release_json_sha256), 0x44);
    fill(input.running_image_sha256, sizeof(input.running_image_sha256), 0x55);
    fill(input.runtime_transcript_sha256,
         sizeof(input.runtime_transcript_sha256), 0x66);
    memcpy(input.observed_at_utc, "2026-08-27T12:34:56Z", 21);
    input.running_secure_version = 3;
    input.hardware_secure_floor = 3;
    input.persistent_minimum_secure_version = 3;
    input.persistent_installed_software_version = 7;
    input.boot_counter = 9;
    input.hardware_security_flags = kFactoryRuntimeAllSecurityFlags;
    input.running_ota_state = FactoryRuntimeOtaState::Valid;
    input.offline_health_passed = true;
    return input;
}

bool goldenVector() {
    FactoryRuntimeReceiptInput input = fixture();
    uint8_t encoded[kFactoryRuntimeReceiptTbsMaximumBytes] = {};
    size_t length = 0;
    CHECK(encodeFactoryRuntimeReceiptTbs(input, encoded, sizeof(encoded), length) ==
          FactoryRuntimeReceiptStatus::Ok);
    const std::string expected =
        "{\"boardIdHex\":\"11111111111111111111111111111111\","
        "\"bootCounter\":9,"
        "\"bootNonceHex\":\"7777777777777777777777777777777777777777777777777777777777777777\","
        "\"ceremonyIdHex\":\"2222222222222222222222222222222222222222222222222222222222222222\","
        "\"challengeNonceHex\":\"3333333333333333333333333333333333333333333333333333333333333333\","
        "\"hardwareSecureFloor\":3,\"hardwareSecurity\":{"
        "\"downloadCacheDisabled\":true,\"downloadDecryptDisabled\":true,"
        "\"downloadEncryptDisabled\":true,\"flashEncryptionEnabled\":true,"
        "\"flashEncryptionReleaseConfigurationValid\":true,"
        "\"flashEncryptionReleaseMode\":true,\"jtagDisabled\":true,"
        "\"nvsKeysLoaded\":true,\"nvsKeysPartitionPresent\":true,"
        "\"otaNamespaceOpen\":true,\"protectedStateInitialized\":true,"
        "\"protectedStatePartitionPresent\":true,\"secureBootEnabled\":true,"
        "\"secureBootReleaseConfigurationValid\":true,"
        "\"state5NamespaceOpen\":true,\"stateNamespaceOpen\":true,"
        "\"uartRomDownloadDisabled\":true},"
        "\"observedAtUtc\":\"2026-08-27T12:34:56Z\","
        "\"offlineHealthPassed\":true,"
        "\"persistentInstalledSoftwareVersion\":7,"
        "\"persistentMinimumSecureVersion\":3,"
        "\"receiptDomain\":\"RangeLink-v2/post-lock-runtime-acceptance-v1\","
        "\"releaseJsonSha256\":\"4444444444444444444444444444444444444444444444444444444444444444\","
        "\"result\":\"passed\","
        "\"runningImageSha256\":\"5555555555555555555555555555555555555555555555555555555555555555\","
        "\"runningOtaState\":\"VALID\",\"runningSecureVersion\":3,"
        "\"runtimeTranscriptSha256\":\"6666666666666666666666666666666666666666666666666666666666666666\"}\n";
    CHECK(length == expected.size());
    CHECK(memcmp(encoded, expected.data(), length) == 0);
    return true;
}

bool rejectsInvalidContract() {
    FactoryRuntimeReceiptInput input = fixture();
    input.hardware_secure_floor = 2;
    CHECK(validateFactoryRuntimeReceipt(input) ==
          FactoryRuntimeReceiptStatus::InvalidSecureVersion);
    input = fixture();
    input.hardware_security_flags &= ~FactoryRuntimeUartRomDownloadDisabled;
    CHECK(validateFactoryRuntimeReceipt(input) ==
          FactoryRuntimeReceiptStatus::IncompleteHardwareSecurity);
    input = fixture();
    input.observed_at_utc[10] = ' ';
    CHECK(validateFactoryRuntimeReceipt(input) ==
          FactoryRuntimeReceiptStatus::InvalidTime);
    input = fixture();
    memcpy(input.observed_at_utc, "2026-02-30T12:34:56Z", 21);
    CHECK(validateFactoryRuntimeReceipt(input) ==
          FactoryRuntimeReceiptStatus::InvalidTime);
    input = fixture();
    memset(input.board_id, 0, sizeof(input.board_id));
    CHECK(validateFactoryRuntimeReceipt(input) ==
          FactoryRuntimeReceiptStatus::InvalidIdentity);
    return true;
}

bool rejectsSmallBuffer() {
    FactoryRuntimeReceiptInput input = fixture();
    uint8_t output[32] = {};
    size_t length = 99;
    CHECK(encodeFactoryRuntimeReceiptTbs(input, output, sizeof(output), length) ==
          FactoryRuntimeReceiptStatus::ResourceLimit);
    CHECK(length == 0);
    return true;
}

} // namespace

int main() {
    size_t passed = 0;
    for (const auto test : {goldenVector, rejectsInvalidContract,
                            rejectsSmallBuffer}) {
        if (!test()) {
            return 1;
        }
        ++passed;
    }
    printf("Factory runtime receipt contract: PASS (%zu tests)\n", passed);
    return 0;
}
