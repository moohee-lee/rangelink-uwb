#include "test_support.h"
#include <openssl/evp.h>
#include <initializer_list>
#include "registration_access_fixture.h"
#include "rangelink_production/physical_button.h"
#include "rangelink_production/pairing_advertisement.h"
#include "rangelink_production/captive_dns.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/registration_configuration.h"

using namespace rangelink::production;

bool testPairingAdvertisementRefresh() {
    PairingAdvertisementRefresh refresh;
    RL_CHECK(refresh.due(2, 100));
    refresh.attempted(2, 100, true);
    RL_CHECK(!refresh.due(2, 60000));
    RL_CHECK(refresh.due(1, 60000));
    refresh.attempted(1, 60000, true);
    // The Hub begins discovery 12 seconds after the opening announcement.
    // This late observer must see a fresh hint within five seconds.
    uint64_t received_at = 0;
    for (uint64_t now = 60001; now <= 76000; ++now) {
        if (refresh.due(1, now)) {
            if (now >= 72000 && received_at == 0) received_at = now;
            refresh.attempted(1, now, true);
        }
    }
    RL_CHECK(received_at == 75000);
    // Closing or consuming the window immediately replaces the open hint.
    RL_CHECK(refresh.due(2, 76001));
    refresh.attempted(2, 76001, true);
    RL_CHECK(!refresh.due(2, 200000));
    // Publication failure is retried at a bounded rate, even for closed state.
    refresh.attempted(2, 200000, false);
    RL_CHECK(!refresh.due(2, 204999));
    RL_CHECK(refresh.due(2, 205000));
    refresh.attempted(2, 205000, true);
    RL_CHECK(!refresh.due(2, 210000));
    RL_CHECK(refresh.due(2, 1));
    return true;
}

bool testPhysicalRegistrationButton() {
    using Action = PhysicalButtonAction;
    for (const uint64_t duration : {20ULL, 2999ULL, 3000ULL, 6999ULL,
                                   7000ULL, 11999ULL, 12000ULL, 20000ULL}) {
        PhysicalButton button;
        const Action expected = duration >= 12000 ? Action::ConfigureWifi :
            duration >= 7000 ? Action::PairSmartThings :
            duration >= 3000 ? Action::OpenRegistration : Action::None;
        RL_CHECK(button.update(true, 1000) == Action::None);
        RL_CHECK(button.update(true, 1000 + duration) == Action::None);
        RL_CHECK(button.update(false, 1000 + duration) == Action::None);
        RL_CHECK(!button.completed());
        RL_CHECK(button.update(false, 1049 + duration) == Action::None);
        RL_CHECK(!button.completed());
        RL_CHECK(button.update(false, 1050 + duration) == expected);
        RL_CHECK(button.completed());
        RL_CHECK_EQ(button.heldMs(), duration);
        RL_CHECK(button.update(false, 1051 + duration) == Action::None);
        RL_CHECK(!button.completed());
    }
    for (const uint64_t duration : {9000ULL, 12000ULL}) {
        PhysicalButton button;
        RL_CHECK(button.update(true, 1000) == Action::None);
        for (const uint64_t edge : {4500ULL, 8000ULL}) {
            RL_CHECK(button.update(false, edge) == Action::None);
            RL_CHECK(button.update(false, edge + 20) == Action::None);
            RL_CHECK(button.update(true, edge + 30) == Action::None);
            RL_CHECK(!button.completed());
        }
        RL_CHECK(button.update(false, 1000 + duration) == Action::None);
        RL_CHECK(button.update(false, 1050 + duration) ==
            (duration == 9000 ? Action::PairSmartThings : Action::ConfigureWifi));
        RL_CHECK_EQ(button.heldMs(), duration);
        RL_CHECK_EQ(button.releaseGlitches(), 2);
        RL_CHECK(button.update(false, 1100 + duration) == Action::None);
    }
    PhysicalButton backward;
    RL_CHECK(backward.update(true, 60000) == Action::None);
    RL_CHECK(backward.update(true, 59999) == Action::None);
    RL_CHECK(backward.update(false, 71000) == Action::None);
    RL_CHECK(backward.update(false, 71050) == Action::None);
    return true;
}

bool testRegistrationAccessPersistenceAndWindow() {
    MemoryRegistrationAccessStore store;
    RegistrationAccess access;
    uint8_t key[32]; memset(key, 0x37, sizeof(key));
    RL_CHECK(access.begin(store));
    RL_CHECK(!access.configured());
    RL_CHECK(!access.openWindow());
    RL_CHECK(access.configure(key));
    RL_CHECK(store.writes == 1);
    RL_CHECK(access.configure(key));
    RL_CHECK(store.writes == 1); // Reconnection does not wear flash.
    access.tick(100);
    RL_CHECK(access.openWindow());
    uint64_t grant = 0;
    RL_CHECK(access.unlock(key, grant));
    RL_CHECK(access.allows(grant));
    access.tick(120099);
    RL_CHECK(access.allows(grant));
    access.tick(120100);
    RL_CHECK(!access.allows(grant));
    RL_CHECK(access.openWindow());
    RL_CHECK(!access.allows(grant));
    RL_CHECK(access.unlock(key, grant));
    uint8_t replacement[32]; memset(replacement, 0x42, sizeof(replacement));
    RL_CHECK(access.configure(replacement));
    RL_CHECK(!access.allows(grant));
    RL_CHECK(access.openWindow());
    RL_CHECK(!access.unlock(key, grant)); // A replaced password cannot use the old cache.
    RL_CHECK(access.unlock(replacement, grant));
    RegistrationAccess restarted;
    RL_CHECK(restarted.begin(store));
    RL_CHECK(restarted.configured());
    RL_CHECK(!restarted.windowOpen());
    RL_CHECK(restarted.openWindow());
    RL_CHECK(!restarted.unlock(key, grant));
    RL_CHECK(restarted.unlock(replacement, grant));
    // No raw reusable input key is stored in either credential record.
    for (const auto &slot : store.slots) {
        for (size_t i = 0; i + sizeof(key) <= sizeof(slot); ++i) {
            RL_CHECK(memcmp(slot + i, key, sizeof(key)) != 0);
            RL_CHECK(memcmp(slot + i, replacement, sizeof(replacement)) != 0);
        }
    }
    store.fail_write = true;
    RL_CHECK(!restarted.configure(key));
    RL_CHECK(!restarted.openWindow());
    RL_CHECK(!restarted.unlock(replacement, grant)); // Uncertain storage cannot use a cached key.
    store.fail_write = false;
    RL_CHECK(restarted.begin(store));
    RL_CHECK(restarted.openWindow());
    RL_CHECK(restarted.unlock(replacement, grant));
    MemoryRegistrationAccessStore changed_store;
    RegistrationAccess changed;
    RL_CHECK(changed.begin(changed_store));
    RL_CHECK(changed.configure(key));
    store = changed_store;
    RL_CHECK(restarted.begin(store)); // Reload must discard a formerly valid RAM cache.
    RL_CHECK(restarted.openWindow());
    RL_CHECK(!restarted.unlock(replacement, grant));
    RL_CHECK(restarted.unlock(key, grant));
    store.slots[1][20] ^= 1;
    RL_CHECK(!restarted.begin(store));
    RL_CHECK(!restarted.openWindow());
    return true;
}

bool testRegistrationAccessGlobalRateLimit() {
    MemoryRegistrationAccessStore store;
    RegistrationAccess access;
    uint8_t key[32] = {1}; uint8_t wrong[32] = {2};
    RL_CHECK(access.begin(store));
    RL_CHECK(access.configure(key));
    access.tick(1000);
    RL_CHECK(access.openWindow());
    uint64_t grant = 123;
    for (int i = 0; i < 5; ++i) {
        RL_CHECK(!access.unlock(wrong, grant));
        RL_CHECK(grant == 0);
        RL_CHECK(access.openWindow()); // A new physical window cannot reset lockout.
    }
    RL_CHECK(!access.unlock(key, grant));
    access.tick(301000);
    RL_CHECK(access.openWindow());
    RL_CHECK(access.unlock(key, grant));
    access.tick(300999);
    RL_CHECK(!access.allows(grant));
    return true;
}

bool testCaptiveDnsBoundaries() {
    uint8_t query[] = {0x12,0x34,1,0,0,1,0,0,0,0,0,0,
        3,'a','p','p',0,0,1,0,1};
    uint8_t reply[512] = {};
    const uint8_t ip[4] = {192,168,4,1};
    RL_CHECK(captiveDnsReply(query, sizeof(query), ip, reply, sizeof(reply)) == sizeof(query) + 16);
    RL_CHECK(reply[0] == 0x12 && reply[1] == 0x34 && reply[7] == 1);
    RL_CHECK(memcmp(reply + sizeof(query) + 12, ip, 4) == 0);
    uint8_t in_place[512] = {};
    memcpy(in_place, query, sizeof(query));
    RL_CHECK(captiveDnsReply(in_place, sizeof(query), ip, in_place, sizeof(in_place)) == sizeof(query) + 16);
    RL_CHECK(memcmp(in_place, reply, sizeof(query) + 16) == 0);
    memcpy(in_place, query, sizeof(query));
    RL_CHECK(captiveDnsReply(in_place, sizeof(query), ip, in_place, sizeof(query)) == 0);
    RL_CHECK(memcmp(in_place, query, sizeof(query)) == 0);
    for (size_t i = 0; i < sizeof(query); ++i) RL_CHECK(captiveDnsReply(query, i, ip, reply, sizeof(reply)) == 0);
    RL_CHECK(captiveDnsReply(query, sizeof(query), ip, reply, sizeof(query)) == 0);
    query[18] = 28; // AAAA returns an empty answer, never a false IPv6 address.
    RL_CHECK(captiveDnsReply(query, sizeof(query), ip, reply, sizeof(reply)) == sizeof(query));
    RL_CHECK(reply[7] == 0);
    query[12] = 0xC0;
    RL_CHECK(captiveDnsReply(query, sizeof(query), ip, reply, sizeof(reply)) == 0);
    query[12] = 3; query[5] = 2;
    RL_CHECK(captiveDnsReply(query, sizeof(query), ip, reply, sizeof(reply)) == 0);
    return true;
}

bool testPasswordPbkdf2KnownAnswer() {
    // RFC-style PBKDF2-HMAC-SHA256 vector, also checked by Python hashlib.
    const uint8_t expected[32] = {0xae,0x4d,0x0c,0x95,0xaf,0x6b,0x46,0xd3,
        0x2d,0x0a,0xdf,0xf9,0x28,0xf0,0x6d,0xd0,0x2a,0x30,0x3f,0x8e,
        0xf3,0xc2,0x51,0xdf,0xd6,0xe2,0xd8,0x5a,0x95,0x47,0x4c,0x43};
    uint8_t actual[32] = {};
    RL_CHECK(CryptoProvider::pbkdf2Sha256(reinterpret_cast<const uint8_t *>("password"), 8,
        reinterpret_cast<const uint8_t *>("salt"), 4, 2, actual) == CryptoStatus::Ok);
    RL_CHECK(memcmp(expected, actual, 32) == 0);
    // The implementation under test uses cloned SHA states; OpenSSL's complete
    // PBKDF2 implementation independently checks padding, binary inputs and rounds.
    uint8_t password[64], salt[64], reference[32];
    for (size_t i = 0; i < 64; ++i) {
        password[i] = static_cast<uint8_t>(i * 37U);
        salt[i] = static_cast<uint8_t>(255U - i * 11U);
    }
    for (size_t password_length : {1U, 32U, 64U}) {
        for (size_t salt_length : {1U, 16U, 64U}) {
            for (uint32_t rounds : {1U, 2U, 257U, 100000U}) {
                RL_CHECK(PKCS5_PBKDF2_HMAC(reinterpret_cast<const char *>(password),
                    static_cast<int>(password_length), salt, static_cast<int>(salt_length),
                    static_cast<int>(rounds), EVP_sha256(), 32, reference) == 1);
                RL_CHECK(CryptoProvider::pbkdf2Sha256(password, password_length,
                    salt, salt_length, rounds, actual) == CryptoStatus::Ok);
                RL_CHECK(memcmp(actual, reference, sizeof(actual)) == 0);
            }
        }
    }
    RL_CHECK(PKCS5_PBKDF2_HMAC(reinterpret_cast<const char *>(password), 32,
        salt, 16, 1000000, EVP_sha256(), 32, reference) == 1);
    RL_CHECK(CryptoProvider::pbkdf2Sha256(password, 32, salt, 16, 1000000, actual) == CryptoStatus::Ok);
    RL_CHECK(memcmp(actual, reference, sizeof(actual)) == 0);
    // A pre-existing RLA1 verifier from an independent PBKDF2 implementation
    // must match after cold boot without rewriting the stored credential.
    MemoryRegistrationAccessStore legacy_store;
    uint8_t *record = legacy_store.slots[0];
    memcpy(record, "RLA1", 4); record[11] = 1;
    memcpy(record + 12, salt, 16);
    RL_CHECK(PKCS5_PBKDF2_HMAC(reinterpret_cast<const char *>(password), 32,
        salt, 16, 100000, EVP_sha256(), 32, record + 28) == 1);
    const ByteSpan persisted = {record, 60};
    RL_CHECK(CryptoProvider::sha256(&persisted, 1, record + 60) == CryptoStatus::Ok);
    legacy_store.present[0] = true;
    RegistrationAccess cold;
    RL_CHECK(cold.begin(legacy_store));
    RL_CHECK(cold.configure(password));
    RL_CHECK(legacy_store.writes == 0);
    for (uint32_t rounds : {0U, 1000001U, UINT32_MAX}) {
        RL_CHECK(CryptoProvider::pbkdf2Sha256(password, 32, salt, 16, rounds, actual) == CryptoStatus::InvalidArgument);
    }
    RL_CHECK(CryptoProvider::pbkdf2Sha256(nullptr, 32, salt, 16, 1, actual) == CryptoStatus::InvalidArgument);
    RL_CHECK(CryptoProvider::pbkdf2Sha256(password, 0, salt, 16, 1, actual) == CryptoStatus::InvalidArgument);
    RL_CHECK(CryptoProvider::pbkdf2Sha256(password, 65, salt, 16, 1, actual) == CryptoStatus::InvalidArgument);
    RL_CHECK(CryptoProvider::pbkdf2Sha256(password, 32, nullptr, 16, 1, actual) == CryptoStatus::InvalidArgument);
    RL_CHECK(CryptoProvider::pbkdf2Sha256(password, 32, salt, 0, 1, actual) == CryptoStatus::InvalidArgument);
    RL_CHECK(CryptoProvider::pbkdf2Sha256(password, 32, salt, 65, 1, actual) == CryptoStatus::InvalidArgument);
    RL_CHECK(CryptoProvider::pbkdf2Sha256(password, 32, salt, 16, 1, nullptr) == CryptoStatus::InvalidArgument);
    return true;
}

bool testRegistrationConfigurationSessionBinding() {
    uint8_t nonce[16], input[58] = {}, output[32];
    for (size_t i = 0; i < sizeof(nonce); ++i) nonce[i] = i;
    memcpy(input, "RLE1AAECAwQFBgcICQoLDA0ODw", 26);
    memset(input + 26, 0x37, 32);
    RL_CHECK(parseRegistrationConfiguration(input, sizeof(input), nonce, output));
    RL_CHECK(memcmp(output, input + 26, 32) == 0);
    for (size_t length = 0; length < sizeof(input); ++length) {
        memset(output, 0x42, 32);
        RL_CHECK(!parseRegistrationConfiguration(input, length, nonce, output));
        for (uint8_t byte : output) RL_CHECK(byte == 0);
    }
    RL_CHECK(!parseRegistrationConfiguration(input, sizeof(input) + 1, nonce, output));
    nonce[0] ^= 1;
    RL_CHECK(!parseRegistrationConfiguration(input, sizeof(input), nonce, output));
    nonce[0] ^= 1;
    input[0] = 'X';
    RL_CHECK(!parseRegistrationConfiguration(input, sizeof(input), nonce, output));
    input[0] = 'R'; memset(input + 26, 0, 32);
    RL_CHECK(!parseRegistrationConfiguration(input, sizeof(input), nonce, output));
    memset(nonce, 0, sizeof(nonce));
    RL_CHECK(!parseRegistrationConfiguration(input, sizeof(input), nonce, output));
    return true;
}
