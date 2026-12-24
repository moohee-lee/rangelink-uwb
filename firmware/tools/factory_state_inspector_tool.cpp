#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/persistent_state.h"

namespace {

using rangelink::production::ByteSpan;
using rangelink::production::CryptoProvider;
using rangelink::production::CryptoStatus;
using rangelink::production::PersistentState;
using rangelink::production::StateCodecStatus;
using rangelink::production::clearPersistentState;
using rangelink::production::decodePersistentState;
using rangelink::production::kPersistentImageMaximumBytes;
using rangelink::production::kPersistentWifiSecurity2SaltBytes;
using rangelink::production::kPersistentWifiSecurity2VerifierBytes;

constexpr char kUsage[] =
    "Usage: factory_state_inspector_tool --state-a FILE --board-id FILE "
    "--board-identity-public FILE --board-identity-fingerprint FILE "
    "--tls-certificate FILE --ota-public-key FILE --pairing-credential-id FILE "
    "--claim-code FILE --wifi-ssid-sha256 FILE --wifi-psk-sha256 FILE "
    "--wifi-security2-salt-sha256 FILE "
    "--wifi-security2-verifier-sha256 FILE --board-epoch UINT64 "
    "--minimum-secure-version UINT32 --installed-software-version UINT64\n";

class StateGuard final {
public:
    explicit StateGuard(PersistentState &state) : state_(state) {}
    ~StateGuard() { clearPersistentState(state_); }
    StateGuard(const StateGuard &) = delete;
    StateGuard &operator=(const StateGuard &) = delete;
private:
    PersistentState &state_;
};

bool parseArguments(int argc, char **argv, std::map<std::string, std::string> &out) {
    if (argc < 2 || (argc % 2) == 0) return false;
    for (int index = 1; index < argc; index += 2) {
        const std::string key(argv[index]);
        if (key.rfind("--", 0) != 0 || key.size() <= 2 ||
            out.find(key) != out.end()) return false;
        out.emplace(key, argv[index + 1]);
    }
    static const char *required[] = {
        "--state-a", "--board-id", "--board-identity-public",
        "--board-identity-fingerprint", "--tls-certificate", "--ota-public-key",
        "--pairing-credential-id", "--claim-code", "--wifi-ssid-sha256",
        "--wifi-psk-sha256", "--wifi-security2-salt-sha256",
        "--wifi-security2-verifier-sha256", "--board-epoch",
        "--minimum-secure-version", "--installed-software-version",
    };
    if (out.size() != sizeof(required) / sizeof(required[0])) return false;
    for (const char *key : required) if (out.find(key) == out.end()) return false;
    return true;
}

bool parseUnsigned64(const std::string &text, uint64_t &out) {
    if (text.empty() || text[0] == '-' || text[0] == '+') return false;
    errno = 0;
    char *end = nullptr;
    const unsigned long long parsed = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0' || parsed == 0) return false;
    out = static_cast<uint64_t>(parsed);
    return true;
}

bool readFile(const std::string &path, uint8_t *out, size_t minimum,
              size_t maximum, size_t &length) {
    length = 0;
    if (out == nullptr || minimum > maximum) return false;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat status {};
    bool ok = fstat(fd, &status) == 0 && S_ISREG(status.st_mode) &&
        status.st_uid == geteuid() && (status.st_mode & 0022) == 0 &&
        status.st_size >= 0 && static_cast<uint64_t>(status.st_size) >= minimum &&
        static_cast<uint64_t>(status.st_size) <= maximum;
    size_t cursor = 0;
    while (ok && cursor < static_cast<size_t>(status.st_size)) {
        const ssize_t count = read(fd, out + cursor,
                                   static_cast<size_t>(status.st_size) - cursor);
        if (count <= 0) { ok = false; break; }
        cursor += static_cast<size_t>(count);
    }
    if (close(fd) != 0) ok = false;
    if (!ok) {
        CryptoProvider::secureZero(out, maximum);
        return false;
    }
    length = cursor;
    return true;
}

template <size_t Size>
bool readExact(const std::string &path, uint8_t (&out)[Size]) {
    size_t length = 0;
    return readFile(path, out, Size, Size, length) && length == Size;
}

bool allZero(const void *data, size_t length) {
    const auto *bytes = static_cast<const uint8_t *>(data);
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate == 0;
}

bool digest(const uint8_t *data, size_t length, uint8_t out[32]) {
    const ByteSpan part = {data, length};
    return CryptoProvider::sha256(&part, 1, out) == CryptoStatus::Ok;
}

bool matchesDigest(const uint8_t *data, size_t length, const uint8_t expected[32]) {
    uint8_t actual[32] = {};
    const bool ok = digest(data, length, actual) &&
        CryptoProvider::constantTimeEqual(actual, expected, sizeof(actual));
    CryptoProvider::secureZero(actual, sizeof(actual));
    return ok;
}

bool verifyBoardKeyPair(const uint8_t private_key[32], const uint8_t public_key[65],
                        const uint8_t fingerprint[32]) {
    static const uint8_t message[] =
        "RangeLink-v2/factory-state-inspector-board-key";
    const ByteSpan preimage = {message, sizeof(message) - 1};
    uint8_t signature[64] = {};
    const bool ok = public_key[0] == 0x04 &&
        matchesDigest(public_key, 65, fingerprint) &&
        CryptoProvider::p256SignRawLowS(private_key, &preimage, 1, signature) ==
            CryptoStatus::Ok &&
        CryptoProvider::p256VerifyRawLowS(public_key, &preimage, 1, signature) ==
            CryptoStatus::Ok;
    CryptoProvider::secureZero(signature, sizeof(signature));
    return ok;
}

bool verifyTlsKeyPair(const uint8_t *certificate, size_t certificate_length,
                      const uint8_t *private_key, size_t private_key_length) {
    const unsigned char *certificate_cursor = certificate;
    const unsigned char *private_cursor = private_key;
    X509 *x509 = d2i_X509(nullptr, &certificate_cursor,
                          static_cast<long>(certificate_length));
    EVP_PKEY *private_value = d2i_AutoPrivateKey(
        nullptr, &private_cursor, static_cast<long>(private_key_length));
    EVP_PKEY *public_value = x509 == nullptr ? nullptr : X509_get_pubkey(x509);
    const bool consumed = certificate_cursor == certificate + certificate_length &&
        private_cursor == private_key + private_key_length;
    const bool ok = x509 != nullptr && private_value != nullptr &&
        public_value != nullptr && consumed && EVP_PKEY_eq(public_value, private_value) == 1;
    EVP_PKEY_free(public_value);
    EVP_PKEY_free(private_value);
    X509_free(x509);
    return ok;
}

int fail(const char *message) {
    std::fprintf(stderr, "factory_state_inspector_tool: %s\n", message);
    return 2;
}

} // namespace

int main(int argc, char **argv) {
    std::map<std::string, std::string> arguments;
    if (!parseArguments(argc, argv, arguments)) {
        std::fputs(kUsage, stderr);
        return 2;
    }
    uint64_t board_epoch = 0;
    uint64_t secure_version = 0;
    uint64_t software_version = 0;
    if (!parseUnsigned64(arguments["--board-epoch"], board_epoch) ||
        !parseUnsigned64(arguments["--minimum-secure-version"], secure_version) ||
        secure_version > UINT32_MAX ||
        !parseUnsigned64(arguments["--installed-software-version"], software_version)) {
        return fail("invalid board epoch or release version");
    }

    uint8_t state_image[kPersistentImageMaximumBytes] = {};
    size_t state_length = 0;
    uint8_t board_id[16] = {};
    uint8_t board_public[65] = {};
    uint8_t board_fingerprint[32] = {};
    uint8_t ota_public[65] = {};
    uint8_t pairing_id[16] = {};
    uint8_t claim_code[16] = {};
    uint8_t wifi_ssid_digest[32] = {};
    uint8_t wifi_psk_digest[32] = {};
    uint8_t security2_salt_digest[32] = {};
    uint8_t security2_verifier_digest[32] = {};
    uint8_t tls_certificate[2048] = {};
    size_t tls_certificate_length = 0;
    const bool inputs_ok =
        readFile(arguments["--state-a"], state_image, 1, sizeof(state_image),
                 state_length) &&
        readExact(arguments["--board-id"], board_id) &&
        readExact(arguments["--board-identity-public"], board_public) &&
        readExact(arguments["--board-identity-fingerprint"], board_fingerprint) &&
        readFile(arguments["--tls-certificate"], tls_certificate, 1,
                 sizeof(tls_certificate), tls_certificate_length) &&
        readExact(arguments["--ota-public-key"], ota_public) &&
        readExact(arguments["--pairing-credential-id"], pairing_id) &&
        readExact(arguments["--claim-code"], claim_code) &&
        readExact(arguments["--wifi-ssid-sha256"], wifi_ssid_digest) &&
        readExact(arguments["--wifi-psk-sha256"], wifi_psk_digest) &&
        readExact(arguments["--wifi-security2-salt-sha256"], security2_salt_digest) &&
        readExact(arguments["--wifi-security2-verifier-sha256"],
                  security2_verifier_digest);
    if (!inputs_ok) return fail("required immutable input is invalid");

    PersistentState state = {};
    StateGuard guard(state);
    if (decodePersistentState(state_image, state_length, state) != StateCodecStatus::Ok) {
        return fail("state_a does not decode under the production codec");
    }
    const auto &provisioning = state.provisioning;
    const auto &pairing = state.pairing;
    if (state.storage_generation != 2 || state.board_epoch != board_epoch ||
        state.board_revision != 1 ||
        !allZero(state.registrations, sizeof(state.registrations)) ||
        !allZero(state.request_results, sizeof(state.request_results)) ||
        !allZero(state.lan_operation_results, sizeof(state.lan_operation_results)) ||
        !allZero(state.lan_results, sizeof(state.lan_results))) {
        return fail("state_a generation/epoch/default caches are not canonical");
    }
    if (!provisioning.board_identity_provisioned ||
        !provisioning.tls_identity_provisioned || !provisioning.ota_key_provisioned ||
        !provisioning.wifi_provisioned || !provisioning.wifi_security2_provisioned ||
        !CryptoProvider::constantTimeEqual(provisioning.board_id.bytes, board_id, 16) ||
        !CryptoProvider::constantTimeEqual(provisioning.board_identity_public_key,
                                           board_public, 65) ||
        !CryptoProvider::constantTimeEqual(provisioning.board_identity_fingerprint,
                                           board_fingerprint, 32) ||
        !verifyBoardKeyPair(provisioning.board_identity_private_key, board_public,
                            board_fingerprint)) {
        return fail("state_a board identity binding is invalid");
    }
    if (provisioning.tls_certificate_length != tls_certificate_length ||
        !CryptoProvider::constantTimeEqual(provisioning.tls_certificate_der,
                                           tls_certificate, tls_certificate_length) ||
        !allZero(provisioning.tls_certificate_der + tls_certificate_length,
                 sizeof(provisioning.tls_certificate_der) - tls_certificate_length) ||
        provisioning.tls_private_key_length == 0 ||
        !allZero(provisioning.tls_private_key_der + provisioning.tls_private_key_length,
                 sizeof(provisioning.tls_private_key_der) -
                     provisioning.tls_private_key_length) ||
        !verifyTlsKeyPair(provisioning.tls_certificate_der,
                          provisioning.tls_certificate_length,
                          provisioning.tls_private_key_der,
                          provisioning.tls_private_key_length)) {
        return fail("state_a TLS certificate/private-key binding is invalid");
    }
    if (!CryptoProvider::constantTimeEqual(provisioning.ota_public_key,
                                           ota_public, 65) ||
        provisioning.minimum_secure_version != secure_version ||
        provisioning.installed_software_version != software_version ||
        provisioning.ota_pending_confirmation ||
        provisioning.ota_pending_partition != 0 ||
        provisioning.ota_pending_secure_version != 0 ||
        provisioning.ota_pending_software_version != 0 ||
        !allZero(provisioning.ota_pending_image_digest,
                 sizeof(provisioning.ota_pending_image_digest))) {
        return fail("state_a OTA identity/version/default state is invalid");
    }
    if (provisioning.wifi_ssid_length == 0 ||
        provisioning.wifi_ssid_length > sizeof(provisioning.wifi_ssid) ||
        provisioning.wifi_psk_length > sizeof(provisioning.wifi_psk) ||
        provisioning.wifi_security2_salt_length !=
            kPersistentWifiSecurity2SaltBytes ||
        provisioning.wifi_security2_verifier_length !=
            kPersistentWifiSecurity2VerifierBytes ||
        !matchesDigest(provisioning.wifi_ssid, provisioning.wifi_ssid_length,
                       wifi_ssid_digest) ||
        !matchesDigest(provisioning.wifi_psk, provisioning.wifi_psk_length,
                       wifi_psk_digest) ||
        !matchesDigest(provisioning.wifi_security2_salt,
                       provisioning.wifi_security2_salt_length,
                       security2_salt_digest) ||
        !matchesDigest(provisioning.wifi_security2_verifier,
                       provisioning.wifi_security2_verifier_length,
                       security2_verifier_digest) ||
        !allZero(provisioning.wifi_ssid + provisioning.wifi_ssid_length,
                 sizeof(provisioning.wifi_ssid) - provisioning.wifi_ssid_length) ||
        !allZero(provisioning.wifi_psk + provisioning.wifi_psk_length,
                 sizeof(provisioning.wifi_psk) - provisioning.wifi_psk_length)) {
        return fail("state_a Wi-Fi/Security-2 binding is invalid");
    }

    static const uint8_t claim_domain[] =
        "RangeLink-v2/pairing-claim-verifier";
    const ByteSpan claim_parts[] = {
        {claim_domain, sizeof(claim_domain) - 1},
        {board_id, sizeof(board_id)},
        {pairing_id, sizeof(pairing_id)},
        {claim_code, sizeof(claim_code)},
    };
    uint8_t expected_claim_verifier[32] = {};
    const bool claim_ok =
        CryptoProvider::sha256(claim_parts, 4, expected_claim_verifier) ==
            CryptoStatus::Ok &&
        pairing.claim_code_provisioned && !pairing.claim_consumed &&
        !pairing.pairing_provisioned && pairing.claim_generation == 1 &&
        CryptoProvider::constantTimeEqual(pairing.claim_credential_id.bytes,
                                           pairing_id, 16) &&
        CryptoProvider::constantTimeEqual(pairing.claim_code_verifier,
                                           expected_claim_verifier, 32) &&
        allZero(pairing.credential_id.bytes, sizeof(pairing.credential_id.bytes)) &&
        allZero(pairing.token_verifier, sizeof(pairing.token_verifier)) &&
        pairing.key_id == 0 && pairing.epoch == 0 &&
        pairing.credential_generation == 0 && pairing.next_receive_sequence == 0 &&
        pairing.next_transmit_sequence == 0;
    CryptoProvider::secureZero(expected_claim_verifier,
                               sizeof(expected_claim_verifier));
    if (!claim_ok) return fail("state_a pairing-claim binding is invalid");

    std::printf("factory_state_inspector_tool: PASS (%zu-byte state_a)\n",
                state_length);
    return 0;
}
