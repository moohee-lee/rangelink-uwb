#include "rangelink_production/uwb_control.h"

#include <string.h>
#if defined(ARDUINO_ARCH_ESP32)
#include <esp_attr.h>
#define RANGELINK_CONTROL_CODE IRAM_ATTR
#else
#define RANGELINK_CONTROL_CODE
#endif

#include "rangelink_production/byte_order.h"
#include "rangelink_production/uwb_round.h"

namespace rangelink {
namespace production {
namespace {

uint16_t little16(const uint8_t *bytes) {
    return static_cast<uint16_t>(bytes[0]) |
        static_cast<uint16_t>(static_cast<uint16_t>(bytes[1]) << 8U);
}

uint32_t little32(const uint8_t *bytes) {
    return static_cast<uint32_t>(bytes[0]) |
        (static_cast<uint32_t>(bytes[1]) << 8U) |
        (static_cast<uint32_t>(bytes[2]) << 16U) |
        (static_cast<uint32_t>(bytes[3]) << 24U);
}

bool sameKeyOwner(const ProvisionedStsMaterial &left, const ProvisionedStsMaterial &right) {
    return left.phy_sts_index_init == right.phy_sts_index_init &&
        CryptoProvider::constantTimeEqual(left.config_digest, right.config_digest, 16) &&
        CryptoProvider::constantTimeEqual(left.privacy_key, right.privacy_key, 16) &&
        CryptoProvider::constantTimeEqual(left.data_protection_key, right.data_protection_key, 16);
}

uint8_t productionScheduleIssue(const uint8_t *payload, size_t length,
                                const uint8_t phone[2], const uint8_t board[2]) {
    // These fixed reason codes diagnose only authenticated profile fields.
    // No address, payload byte or key is exported by this helper.
    const bool terminated = length == 31U && little16(payload + 29) == 0xF800U;
    if (length != 29U && !terminated) return static_cast<uint8_t>(32U + length);
    if (little16(payload) != 0x901BU || payload[2] != 0xFF ||
        payload[3] != 0x18 || payload[4] != 0x5A) return 2;
    if (payload[5] != 3U) return 3;
    if (payload[6] != 5U) return 4;
    if (payload[7] != 0U || payload[8] != 0U) return 5;
    const uint8_t messages[5] = {0, 1, 2, 4, 5};
    const bool controller[5] = {true, false, true, true, false};
    for (uint8_t index = 0; index < 5; ++index) {
        const uint16_t address = little16(controller[index] ? phone : board);
        const uint32_t entry = little32(payload + 9U + 4U * index);
        if ((entry & 1U) != (controller[index] ? 1U : 0U)) return 6;
        if (((entry >> 1U) & 0xFFU) != index + 1U) return 7;
        if (((entry >> 9U) & 0xFFFFU) != address) return 8;
        if (((entry >> 25U) & 0xFU) != messages[index]) return 9;
        if ((entry & 0xE0000000U) != 0) return 10;
    }
    return 0;
}

} // namespace

bool prepareUwbControlKeyWindow(const ProvisionedStsMaterial &material,
                                uint32_t reference_index, UwbControlKeyWindow &window) {
    ProvisionedStsMaterial seed = material;
    CryptoProvider::secureZero(&window, sizeof(window));
    if (seed.phy_sts_index_init == 0 || reference_index < seed.phy_sts_index_init) {
        ProvisionedStsCrypto::clear(seed);
        return false;
    }
    const uint32_t base = reference_index -
        (reference_index - seed.phy_sts_index_init) % kProductionUwbSlotsPerBlock;
    for (size_t block = 0; block < kUwbControlKeyWindowBlocks; ++block) {
        const uint64_t index = static_cast<uint64_t>(base) +
            block * kProductionUwbSlotsPerBlock;
        if (index > UINT32_MAX) break;
        ProvisionedStsMaterial &prepared = window.materials[block];
        prepared = seed;
        if (prepared.crypto_sts_index != index &&
            ProvisionedStsCrypto::rotate(prepared, static_cast<uint32_t>(index)) != PstsStatus::Ok) {
            ProvisionedStsCrypto::clear(seed);
            CryptoProvider::secureZero(&window, sizeof(window));
            return false;
        }
        ++window.count;
    }
    ProvisionedStsCrypto::clear(seed);
    return window.count != 0;
}

bool advanceUwbControlKeyWindow(const ProvisionedStsMaterial &material,
                                UwbControlKeyWindow &window) {
    if (window.count == 0 || window.count > kUwbControlKeyWindowBlocks) return false;
    size_t oldest = 0;
    uint32_t newest = 0;
    for (size_t index = 0; index < window.count; ++index) {
        const ProvisionedStsMaterial &entry = window.materials[index];
        if (!sameKeyOwner(entry, material)) return false;
        if (entry.crypto_sts_index < window.materials[oldest].crypto_sts_index) oldest = index;
        if (entry.crypto_sts_index > newest) newest = entry.crypto_sts_index;
    }
    const uint64_t desired_last = static_cast<uint64_t>(material.crypto_sts_index) +
        (kUwbControlKeyWindowBlocks - 1U) * kProductionUwbSlotsPerBlock;
    if (newest >= desired_last) return true;
    const uint64_t next = static_cast<uint64_t>(newest > material.crypto_sts_index
        ? newest : material.crypto_sts_index) + kProductionUwbSlotsPerBlock;
    if (next > UINT32_MAX) return true;
    ProvisionedStsMaterial prepared = material;
    if (ProvisionedStsCrypto::rotate(prepared, static_cast<uint32_t>(next)) != PstsStatus::Ok) {
        ProvisionedStsCrypto::clear(prepared);
        return false;
    }
    if (window.count < kUwbControlKeyWindowBlocks) oldest = window.count++;
    window.materials[oldest] = prepared;
    ProvisionedStsCrypto::clear(prepared);
    return true;
}

UwbControlStatus RANGELINK_CONTROL_CODE authenticateUwbControlFrame(
    const ProvisionedStsMaterial &material,
    const uint8_t *frame,
    size_t length,
    uint32_t session_id,
    const uint8_t phone_address[2],
    const uint8_t board_address[2],
    uint32_t last_control_sts_index,
    uint32_t &control_sts_index,
    ProvisionedStsMaterial *accepted_material,
    uint8_t *schedule_issue,
    const UwbControlKeyWindow *key_window
) {
    control_sts_index = 0;
    if (schedule_issue != nullptr) *schedule_issue = 0;
    if (accepted_material == &material) return UwbControlStatus::InvalidFrame;
    if (accepted_material != nullptr) ProvisionedStsCrypto::clear(*accepted_material);
    if (key_window != nullptr && key_window->count > kUwbControlKeyWindowBlocks) {
        return UwbControlStatus::InvalidFrame;
    }
    constexpr size_t header_length = 28;
    constexpr size_t mic_length = 8;
    if (frame == nullptr || phone_address == nullptr || board_address == nullptr ||
        session_id == 0 || material.phy_sts_index_init == 0 ||
        length <= header_length + mic_length || length > 127U ||
        little16(frame) != 0x2B49U || frame[4] != 0x26U ||
        little16(frame + 5) != 0x0013U || frame[7] != 0xFF ||
        frame[8] != 0x18 || frame[9] != 0x5A ||
        little16(frame + 26) != 0x3F00U ||
        (memcmp(frame + 2, board_address, 2) != 0 &&
         little16(frame + 2) != 0xFFFFU)) return UwbControlStatus::InvalidFrame;

    uint8_t header[16] = {};
    if (ProvisionedStsCrypto::decryptHeaderInformation(material, frame + 10, header) !=
        PstsStatus::Ok) return UwbControlStatus::AuthenticationFailed;
    bool matches = little32(header + 8) == session_id;
    for (size_t index = 0; index < 8; ++index) matches = matches && header[index] == 8U;
    const uint32_t candidate = little32(header + 12);
    CryptoProvider::secureZero(header, sizeof(header));
    if (!matches) return UwbControlStatus::WrongSession;
    if (candidate < material.phy_sts_index_init || candidate <= last_control_sts_index ||
        candidate > UINT32_MAX - kProductionUwbResultSlot) return UwbControlStatus::Replay;

    // A hopped RCM carries this round's PHY index. Keys rotate at the first
    // slot of the block, whereas the CCM nonce and ranging STS use the actual
    // frame/slot index. Round relative to the session's initial index, never
    // to zero (the initial index is derived and need not be block-aligned).
    const uint32_t relative_slot = candidate - material.phy_sts_index_init;
    if (relative_slot % kProductionUwbSlotsPerRound != 0) {
        return UwbControlStatus::UnsupportedSchedule;
    }
    const uint32_t rotation_index = candidate -
        relative_slot % kProductionUwbSlotsPerBlock;
    ProvisionedStsMaterial rotated = material;
    if (key_window != nullptr) {
        for (size_t index = 0; index < key_window->count; ++index) {
            const ProvisionedStsMaterial &prepared = key_window->materials[index];
            if (prepared.crypto_sts_index == rotation_index && sameKeyOwner(prepared, material)) {
                rotated = prepared;
                break;
            }
        }
    }
    // The input is already derived session material. Reuse it within a block;
    // do not repeat three KDFs between the RCM and its following 2ms RIM slot.
    if (rotated.crypto_sts_index != rotation_index &&
        ProvisionedStsCrypto::rotate(rotated, rotation_index) != PstsStatus::Ok) {
        ProvisionedStsCrypto::clear(rotated);
        return UwbControlStatus::AuthenticationFailed;
    }
    const size_t payload_length = length - header_length - mic_length;
    uint8_t plaintext[127U - header_length - mic_length] = {};
    const PstsStatus authenticated = ProvisionedStsCrypto::decryptPayload(
        rotated, phone_address, 2, candidate, frame, header_length,
        frame + header_length, payload_length,
        frame + header_length + payload_length, plaintext);
    if (authenticated != PstsStatus::Ok) {
        ProvisionedStsCrypto::clear(rotated);
        CryptoProvider::secureZero(plaintext, sizeof(plaintext));
        return UwbControlStatus::AuthenticationFailed;
    }
    const uint8_t issue = productionScheduleIssue(
        plaintext, payload_length, phone_address, board_address);
    const bool valid = issue == 0;
    if (schedule_issue != nullptr) *schedule_issue = issue;
    CryptoProvider::secureZero(plaintext, sizeof(plaintext));
    if (valid && accepted_material != nullptr) *accepted_material = rotated;
    ProvisionedStsCrypto::clear(rotated);
    if (!valid) return UwbControlStatus::UnsupportedSchedule;
    control_sts_index = candidate;
    return UwbControlStatus::Ok;
}

} // namespace production
} // namespace rangelink
