#include "test_support.h"

#include <initializer_list>
#include <string.h>

#include "rangelink_production/uwb_control.h"

using namespace rangelink::production;

namespace {

bool decode(const char *hex, uint8_t *bytes, size_t length) {
    if (strlen(hex) != 2U * length) return false;
    for (size_t index = 0; index < length; ++index) {
        unsigned value = 0;
        for (size_t half = 0; half < 2; ++half) {
            const char c = hex[2U * index + half];
            if (c >= '0' && c <= '9') value = 16U * value + static_cast<unsigned>(c - '0');
            else if (c >= 'A' && c <= 'F') value = 16U * value + static_cast<unsigned>(c - 'A') + 10U;
            else return false;
        }
        bytes[index] = static_cast<uint8_t>(value);
    }
    return true;
}

} // namespace

bool testProductionUwbAuthenticatedControl() {
    ProvisionedStsConfig config = {};
    config.session_id = 0x01234567U;
    config.channel = 9;
    config.preamble_code_index = 10;
    config.slot_duration_rstu = 2400;
    memcpy(config.session_key, "DynamicSTSNoRot0", 16);
    ProvisionedStsMaterial material = {};
    RL_CHECK_EQ(ProvisionedStsCrypto::derive(config, material), PstsStatus::Ok);
    const uint8_t phone[2] = {0x12, 0x34};
    const uint8_t board[2] = {0x56, 0x78};
    const uint8_t other[2] = {0x12, 0x35};
    // Independent Python AES-ECB/AES-CCM frame: control index advances by
    // 240 slots, not by the six messages actually sent in a ranging round.
    uint8_t frame[65] = {};
    RL_CHECK(decode(
        "492B5678261300FF185AC6DD2D5BC392F90C6A202CBEEA78013C003F5F230EF652894AC6CBC459812A4F99E712BB55838D377AEBEBA5E9579403FC5A76ED9F8FF0",
        frame, sizeof(frame)));
    const uint32_t expected = 0x4630CE0BU;
    uint32_t accepted = 99;
    const ProvisionedStsMaterial initial = material;
    ProvisionedStsMaterial rotated = {};
    RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, phone, board, expected - 120U, accepted, &rotated), UwbControlStatus::Ok);
    RL_CHECK_EQ(accepted, expected);
    RL_CHECK_EQ(rotated.crypto_sts_index, expected);
    uint8_t expected_secret[16] = {};
    RL_CHECK(decode("46A092E3E18EE04E0150113FC90BD426", expected_secret, 16));
    RL_CHECK(memcmp(rotated.authentication_key, expected_secret, 16) == 0);
    RL_CHECK(decode("D1064763C47D7AA14630CE0B36B1264E", expected_secret, 16));
    RL_CHECK(memcmp(rotated.sts_v, expected_secret, 16) == 0);
    RL_CHECK(memcmp(rotated.authentication_key, initial.authentication_key, 16) != 0);
    RL_CHECK(memcmp(rotated.privacy_key, initial.privacy_key, 16) == 0);
    RL_CHECK(memcmp(&material, &initial, sizeof(material)) == 0);
    RL_CHECK_EQ(ProvisionedStsCrypto::rotate(material, material.phy_sts_index_init - 1U),
                PstsStatus::InvalidConfiguration);
    RL_CHECK(memcmp(&material, &initial, sizeof(material)) == 0);
    for (const uint32_t floor : {expected, expected + 1U}) {
        RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
            config.session_id, phone, board, floor, accepted), UwbControlStatus::Replay);
        RL_CHECK_EQ(accepted, 0U);
    }
    RL_CHECK(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id + 1U, phone, board, 0, accepted) != UwbControlStatus::Ok);
    RL_CHECK_EQ(accepted, 0U);
    RL_CHECK(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, other, board, 0, accepted) != UwbControlStatus::Ok);
    RL_CHECK_EQ(accepted, 0U);
    RL_CHECK(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, phone, other, 0, accepted) != UwbControlStatus::Ok);
    RL_CHECK_EQ(accepted, 0U);
    for (size_t length = 0; length < sizeof(frame); ++length) {
        RL_CHECK(authenticateUwbControlFrame(material, frame, length,
            config.session_id, phone, board, 0, accepted) != UwbControlStatus::Ok);
        RL_CHECK_EQ(accepted, 0U);
    }
    for (size_t index = 0; index < sizeof(frame); ++index) {
        for (uint8_t bit = 0; bit < 8; ++bit) {
            frame[index] ^= static_cast<uint8_t>(1U << bit);
            RL_CHECK(authenticateUwbControlFrame(material, frame, sizeof(frame),
                config.session_id, phone, board, 0, accepted) != UwbControlStatus::Ok);
            RL_CHECK_EQ(accepted, 0U);
            frame[index] ^= static_cast<uint8_t>(1U << bit);
        }
    }
    // IEEE payload termination is a separate, zero-length payload IE.
    uint8_t terminated[67] = {};
    RL_CHECK(decode("492B5678261300FF185AC6DD2D5BC392F90C6A202CBEEA78013C003F5F230EF652894AC6CBC459812A4F99E712BB55838D377AEBEBA5E957942D885995FDF00F0611C2", terminated, sizeof(terminated)));
    RL_CHECK_EQ(authenticateUwbControlFrame(material, terminated, sizeof(terminated),
        config.session_id, phone, board, 0, accepted, &rotated), UwbControlStatus::Ok);
    RL_CHECK_EQ(accepted, expected);
    // A correctly authenticated arbitrary two-byte suffix is not a terminator.
    RL_CHECK(decode("492B5678261300FF185AC6DD2D5BC392F90C6A202CBEEA78013C003F5F230EF652894AC6CBC459812A4F99E712BB55838D377AEBEBA5E957942D70503B92151A886BAD", terminated, sizeof(terminated)));
    RL_CHECK_EQ(authenticateUwbControlFrame(material, terminated, sizeof(terminated),
        config.session_id, phone, board, 0, accepted, &rotated), UwbControlStatus::UnsupportedSchedule);
    RL_CHECK_EQ(accepted, 0U);
    // Valid AEAD is insufficient: the controller cannot assign the board's
    // response slot to itself under this fixed production profile.
    RL_CHECK(decode(
        "492B5678261300FF185AC6DD2D5BC392F90C6A202CBEEA78013C003F5F230EF652894AC6CBC459812A4E99E712BB55838D377AEBEBA5E95794ECAFDFB09444A460",
        frame, sizeof(frame)));
    RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, phone, board, 0, accepted, &rotated), UwbControlStatus::UnsupportedSchedule);
    RL_CHECK_EQ(accepted, 0U);
    const uint8_t *secret_bytes = reinterpret_cast<const uint8_t *>(&rotated);
    for (size_t index = 0; index < sizeof(rotated); ++index) RL_CHECK_EQ(secret_bytes[index], 0U);
    ProvisionedStsCrypto::clear(material);
    return true;
}

bool testProductionUwbHoppedControl() {
    ProvisionedStsConfig config = {};
    config.session_id = 0x01234567U;
    config.channel = 9;
    config.preamble_code_index = 10;
    config.slot_duration_rstu = 2400;
    memcpy(config.session_key, "DynamicSTSNoRot0", 16);
    ProvisionedStsMaterial material = {};
    RL_CHECK_EQ(ProvisionedStsCrypto::derive(config, material), PstsStatus::Ok);
    const uint8_t phone[2] = {0x12, 0x34};
    const uint8_t board[2] = {0x56, 0x78};
    // Independent Python fixtures in fira_crypto_vectors.json. The initial
    // index is deliberately not divisible by 120. Hopping changes the frame
    // nonce/index, while all rounds within one block share its rotated keys.
    struct Fixture {
        uint32_t offset;
        uint32_t rotation_offset;
        const char *frame;
        const char *key;
    };
    const Fixture fixtures[] = {
        {6, 0,
         "492B5678261300FF185AE805F138E068C713D8DF38F05309E38A003FBE5757FE7165323D0A5CF10513CC0F1A20C27D0ADC6B9DC8D8C22438E9080E754D0DA20C39",
         "1FF5E7E5C3C55849AED85E3679B7D57B"},
        {282, 240,
         "492B5678261300FF185AEAD446E5F86B3A60B4179E4AB916D348003F807C55B323F943D21BDD495C1D3CB9FC84E3E89C2FD7098072F1BFE916F0C191D79F551E30",
         "46A092E3E18EE04E0150113FC90BD426"},
        {354, 240,
         "492B5678261300FF185A4CBB1B5F65620481C0BEED9F5E0F5AE4003F9E318185CB0E8F0E191B4BB13B5503BAE1BC073E2C93252B8ED744797D51F0E34145281932",
         "46A092E3E18EE04E0150113FC90BD426"},
        {360, 360,
         "492B5678261300FF185A09CC99AD1175AE39CF9537E8B0D0E7CF003F69738B97C480AC18CC227EAA5F0D2865A6062CC03579B32B222E47A6959015D9D4BBD519F4",
         "371E4B9B0EC749DC5982B37479C4EBAE"},
    };
    uint32_t floor = 0;
    for (const Fixture &fixture : fixtures) {
        uint8_t frame[65] = {};
        RL_CHECK(decode(fixture.frame, frame, sizeof(frame)));
        uint32_t accepted = 0;
        ProvisionedStsMaterial rotated = {};
        RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
            config.session_id, phone, board, floor, accepted, &rotated), UwbControlStatus::Ok);
        RL_CHECK_EQ(accepted, material.phy_sts_index_init + fixture.offset);
        RL_CHECK_EQ(rotated.crypto_sts_index, material.phy_sts_index_init + fixture.rotation_offset);
        uint8_t expected_key[16] = {};
        RL_CHECK(decode(fixture.key, expected_key, sizeof(expected_key)));
        RL_CHECK(memcmp(rotated.authentication_key, expected_key, sizeof(expected_key)) == 0);
        floor = accepted;
        material = rotated;
        // Re-entering the same block cannot lower the frame replay floor.
        RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
            config.session_id, phone, board, floor, accepted, &rotated), UwbControlStatus::Replay);
        RL_CHECK_EQ(accepted, 0U);
        const uint8_t *bytes = reinterpret_cast<const uint8_t *>(&rotated);
        for (size_t index = 0; index < sizeof(rotated); ++index) RL_CHECK_EQ(bytes[index], 0U);
    }
    // A frame secured with the old, incorrect per-round key is not accepted
    // as a compatibility fallback, even though its header/session are valid.
    uint8_t wrong_rotation[65] = {};
    RL_CHECK(decode(
        "492B5678261300FF185AEAD446E5F86B3A60B4179E4AB916D348003F8981CCE315906292D3B4780109272CC8E8F7D09DC32F0D3C311D6AE6203A93238CDB20C480",
        wrong_rotation, sizeof(wrong_rotation)));
    uint32_t accepted = 99;
    RL_CHECK_EQ(authenticateUwbControlFrame(material, wrong_rotation, sizeof(wrong_rotation),
        config.session_id, phone, board, 0, accepted), UwbControlStatus::AuthenticationFailed);
    RL_CHECK_EQ(accepted, 0U);
    ProvisionedStsCrypto::clear(material);
    return true;
}

bool testProductionUwbPreparedBlockKeys() {
    ProvisionedStsConfig config = {};
    config.session_id = 0x01234567U;
    config.channel = 9;
    config.preamble_code_index = 10;
    config.slot_duration_rstu = 2400;
    memcpy(config.session_key, "DynamicSTSNoRot0", 16);
    ProvisionedStsMaterial material = {};
    RL_CHECK_EQ(ProvisionedStsCrypto::derive(config, material), PstsStatus::Ok);
    const uint32_t initial = material.phy_sts_index_init;
    UwbControlKeyWindow window = {};
    RL_CHECK(prepareUwbControlKeyWindow(material, initial + 6U, window));
    RL_CHECK_EQ(window.count, kUwbControlKeyWindowBlocks);
    for (size_t index = 0; index < window.count; ++index) {
        RL_CHECK_EQ(window.materials[index].crypto_sts_index, initial + index * 120U);
    }
    const uint8_t phone[2] = {0x12, 0x34};
    const uint8_t board[2] = {0x56, 0x78};
    uint8_t frame[65] = {};
    RL_CHECK(decode(
        "492B5678261300FF185AEAD446E5F86B3A60B4179E4AB916D348003F807C55B323F943D21BDD495C1D3CB9FC84E3E89C2FD7098072F1BFE916F0C191D79F551E30",
        frame, sizeof(frame)));
    uint32_t accepted = 99;
    ProvisionedStsMaterial output = {};
    RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, phone, board, 0, accepted, &output, nullptr, &window), UwbControlStatus::Ok);
    RL_CHECK_EQ(accepted, initial + 282U);
    RL_CHECK_EQ(output.crypto_sts_index, initial + 240U);
    uint8_t expected_key[16] = {};
    RL_CHECK(decode("46A092E3E18EE04E0150113FC90BD426", expected_key, sizeof(expected_key)));
    RL_CHECK(memcmp(output.authentication_key, expected_key, sizeof(expected_key)) == 0);
    // Advance does at most one KDF block per completed exchange, and leaves
    // enough lookahead once called for each of the two blocks consumed here.
    RL_CHECK(advanceUwbControlKeyWindow(output, window));
    RL_CHECK_EQ(window.materials[0].crypto_sts_index, initial + 960U);
    RL_CHECK(advanceUwbControlKeyWindow(output, window));
    RL_CHECK_EQ(window.materials[1].crypto_sts_index, initial + 1080U);
    const UwbControlKeyWindow advanced = window;
    RL_CHECK(advanceUwbControlKeyWindow(output, window));
    RL_CHECK(memcmp(&window, &advanced, sizeof(window)) == 0);
    // A cached key still requires the complete MIC, schedule and replay checks.
    for (bool replay : {false, true}) {
        memset(&output, 0xA5, sizeof(output));
        if (!replay) frame[64] ^= 1U;
        RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
            config.session_id, phone, board, replay ? initial + 282U : 0U,
            accepted, &output, nullptr, &window),
            replay ? UwbControlStatus::Replay : UwbControlStatus::AuthenticationFailed);
        if (!replay) frame[64] ^= 1U;
        RL_CHECK_EQ(accepted, 0U);
        const uint8_t *bytes = reinterpret_cast<const uint8_t *>(&output);
        for (size_t n = 0; n < sizeof(output); ++n) RL_CHECK_EQ(bytes[n], 0U);
    }
    // Corrupt matching cached payload material cannot bypass the MIC.
    window.materials[2].payload_key[0] ^= 1U;
    RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, phone, board, 0, accepted, &output, nullptr, &window),
        UwbControlStatus::AuthenticationFailed);
    RL_CHECK_EQ(accepted, 0U);
    // An unrelated session's entry is ignored; derive from the trusted seed.
    window.materials[2].privacy_key[0] ^= 1U;
    RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, phone, board, 0, accepted, &output, nullptr, &window), UwbControlStatus::Ok);
    RL_CHECK(memcmp(output.authentication_key, expected_key, sizeof(expected_key)) == 0);
    RL_CHECK(!advanceUwbControlKeyWindow(material, window));
    // An out-of-window frame follows the original authenticated KDF path.
    window.count = 0;
    RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, phone, board, 0, accepted, &output, nullptr, &window), UwbControlStatus::Ok);
    window.count = kUwbControlKeyWindowBlocks + 1U;
    RL_CHECK_EQ(authenticateUwbControlFrame(material, frame, sizeof(frame),
        config.session_id, phone, board, 0, accepted, &output, nullptr, &window), UwbControlStatus::InvalidFrame);
    RL_CHECK_EQ(accepted, 0U);
    RL_CHECK(!advanceUwbControlKeyWindow(material, window));
    RL_CHECK(!prepareUwbControlKeyWindow(material, initial - 1U, window));
    const uint8_t *window_bytes = reinterpret_cast<const uint8_t *>(&window);
    for (size_t n = 0; n < sizeof(window); ++n) RL_CHECK_EQ(window_bytes[n], 0U);
    // End-of-index-space preparation is bounded and never wraps to old keys.
    RL_CHECK(prepareUwbControlKeyWindow(material, UINT32_MAX, window));
    RL_CHECK_EQ(window.count, 1U);
    RL_CHECK(advanceUwbControlKeyWindow(window.materials[0], window));
    RL_CHECK_EQ(window.count, 1U);
    ProvisionedStsCrypto::clear(material);
    ProvisionedStsCrypto::clear(output);
    CryptoProvider::secureZero(&window, sizeof(window));
    return true;
}
