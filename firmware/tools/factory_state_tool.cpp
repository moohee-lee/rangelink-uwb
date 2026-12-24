#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/pairing.h"
#include "rangelink_production/persistent_state.h"

namespace {

using rangelink::core::FixedBytes;
using rangelink::production::AtomicPersistentStore;
using rangelink::production::ByteSpan;
using rangelink::production::CryptoProvider;
using rangelink::production::CryptoStatus;
using rangelink::production::LanStatus;
using rangelink::production::PairingClaimController;
using rangelink::production::PersistentState;
using rangelink::production::StateBlobStore;
using rangelink::production::StateCodecStatus;
using rangelink::production::clearPersistentState;
using rangelink::production::decodePersistentState;
using rangelink::production::initializeEmptyState;
using rangelink::production::kPersistentImageMaximumBytes;
using rangelink::production::kPersistentTlsCertificateMaximumBytes;
using rangelink::production::kPersistentTlsPrivateKeyMaximumBytes;
using rangelink::production::kPersistentWifiPskMaximumBytes;
using rangelink::production::kPersistentWifiSecurity2SaltBytes;
using rangelink::production::kPersistentWifiSecurity2VerifierBytes;
using rangelink::production::kPersistentWifiSsidMaximumBytes;

constexpr char kUsage[] =
    "Usage: factory_state_tool "
    "--board-id FILE --board-identity-private FILE "
    "--board-identity-public FILE --board-identity-fingerprint FILE "
    "--tls-certificate FILE --tls-private-key FILE --ota-public-key FILE "
    "--wifi-ssid FILE --wifi-psk FILE --wifi-security2-salt FILE "
    "--wifi-security2-verifier FILE --pairing-credential-id FILE "
    "--claim-code FILE --board-epoch UINT64 --minimum-secure-version UINT32 "
    "--installed-software-version UINT64 --output FILE\n";

class MemoryStore final : public StateBlobStore {
public:
    MemoryStore() : lengths_{} { std::memset(images_, 0, sizeof(images_)); }

    ~MemoryStore() override {
        CryptoProvider::secureZero(images_, sizeof(images_));
        CryptoProvider::secureZero(lengths_, sizeof(lengths_));
    }

    bool readSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || output == nullptr || lengths_[slot] > capacity) return false;
        std::memcpy(output, images_[slot], lengths_[slot]);
        length = lengths_[slot];
        return true;
    }

    bool writeSlot(uint8_t slot, const uint8_t *input, size_t length) override {
        if (slot > 1 || input == nullptr || length == 0 ||
            length > sizeof(images_[slot])) return false;
        CryptoProvider::secureZero(images_[slot], sizeof(images_[slot]));
        std::memcpy(images_[slot], input, length);
        lengths_[slot] = length;
        return true;
    }

    const uint8_t *slot(uint8_t index) const { return images_[index]; }
    size_t length(uint8_t index) const { return lengths_[index]; }

private:
    uint8_t images_[2][kPersistentImageMaximumBytes];
    size_t lengths_[2];
};

class PersistentStateGuard final {
public:
    explicit PersistentStateGuard(PersistentState &state) : state_(state) {}
    ~PersistentStateGuard() { clearPersistentState(state_); }

    PersistentStateGuard(const PersistentStateGuard &) = delete;
    PersistentStateGuard &operator=(const PersistentStateGuard &) = delete;

private:
    PersistentState &state_;
};

class SensitiveInputGuard final {
public:
    SensitiveInputGuard(
        uint8_t *board_private,
        size_t board_private_length,
        uint8_t *claim_code,
        size_t claim_code_length,
        uint8_t *security2_verifier,
        size_t security2_verifier_length
    ) : board_private_(board_private),
        board_private_length_(board_private_length),
        claim_code_(claim_code),
        claim_code_length_(claim_code_length),
        security2_verifier_(security2_verifier),
        security2_verifier_length_(security2_verifier_length) {}

    ~SensitiveInputGuard() {
        CryptoProvider::secureZero(board_private_, board_private_length_);
        CryptoProvider::secureZero(claim_code_, claim_code_length_);
        CryptoProvider::secureZero(security2_verifier_,
                                   security2_verifier_length_);
    }

    SensitiveInputGuard(const SensitiveInputGuard &) = delete;
    SensitiveInputGuard &operator=(const SensitiveInputGuard &) = delete;

private:
    uint8_t *board_private_;
    size_t board_private_length_;
    uint8_t *claim_code_;
    size_t claim_code_length_;
    uint8_t *security2_verifier_;
    size_t security2_verifier_length_;
};

bool parseArguments(
    int argc,
    char **argv,
    std::map<std::string, std::string> &output
) {
    if (argc < 2 || (argc % 2) == 0) return false;
    for (int index = 1; index < argc; index += 2) {
        const std::string key(argv[index]);
        if (key.rfind("--", 0) != 0 || key.size() <= 2 ||
            output.find(key) != output.end()) return false;
        output.emplace(key, argv[index + 1]);
    }
    static const char *required[] = {
        "--board-id",
        "--board-identity-private",
        "--board-identity-public",
        "--board-identity-fingerprint",
        "--tls-certificate",
        "--tls-private-key",
        "--ota-public-key",
        "--wifi-ssid",
        "--wifi-psk",
        "--wifi-security2-salt",
        "--wifi-security2-verifier",
        "--pairing-credential-id",
        "--claim-code",
        "--board-epoch",
        "--minimum-secure-version",
        "--installed-software-version",
        "--output",
    };
    if (output.size() != sizeof(required) / sizeof(required[0])) return false;
    for (const char *key : required) {
        if (output.find(key) == output.end()) return false;
    }
    return true;
}

bool parseUnsigned64(const std::string &text, uint64_t &output) {
    if (text.empty() || text[0] == '-' || text[0] == '+') return false;
    errno = 0;
    char *end = nullptr;
    const unsigned long long parsed = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0') return false;
    output = static_cast<uint64_t>(parsed);
    return output != 0;
}

bool readFile(
    const std::string &path,
    uint8_t *output,
    size_t minimum,
    size_t maximum,
    size_t &length
) {
    length = 0;
    if (output == nullptr || minimum > maximum) return false;
    const int descriptor = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) return false;
    struct stat status {};
    bool ok = fstat(descriptor, &status) == 0 && S_ISREG(status.st_mode) &&
        status.st_size >= 0 && static_cast<uint64_t>(status.st_size) <= maximum &&
        static_cast<uint64_t>(status.st_size) >= minimum;
    size_t cursor = 0;
    while (ok && cursor < static_cast<size_t>(status.st_size)) {
        const ssize_t count = read(
            descriptor, output + cursor, static_cast<size_t>(status.st_size) - cursor);
        if (count <= 0) {
            ok = false;
            break;
        }
        cursor += static_cast<size_t>(count);
    }
    if (close(descriptor) != 0) ok = false;
    if (!ok) {
        CryptoProvider::secureZero(output, maximum);
        return false;
    }
    length = cursor;
    return true;
}

template <size_t Size>
bool readExact(const std::string &path, uint8_t (&output)[Size]) {
    size_t length = 0;
    return readFile(path, output, Size, Size, length) && length == Size;
}

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate != 0;
}

bool verifyBoardIdentity(
    const uint8_t private_key[32],
    const uint8_t public_key[65],
    const uint8_t expected_fingerprint[32]
) {
    static const uint8_t check_message[] =
        "RangeLink-v2/factory-board-identity-key-check";
    const ByteSpan preimage = {check_message, sizeof(check_message) - 1U};
    uint8_t actual_fingerprint[32] = {};
    uint8_t signature[64] = {};
    const ByteSpan public_span = {public_key, 65};
    const bool ok = CryptoProvider::sha256(
            &public_span, 1, actual_fingerprint) == CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            actual_fingerprint, expected_fingerprint, sizeof(actual_fingerprint)) &&
        CryptoProvider::p256SignRawLowS(
            private_key, &preimage, 1, signature) == CryptoStatus::Ok &&
        CryptoProvider::p256VerifyRawLowS(
            public_key, &preimage, 1, signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(actual_fingerprint, sizeof(actual_fingerprint));
    CryptoProvider::secureZero(signature, sizeof(signature));
    return ok;
}

bool writeExclusive(const std::string &path, const uint8_t *data, size_t length) {
    if (data == nullptr || length == 0) return false;
    const int descriptor = open(
        path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (descriptor < 0) return false;
    size_t cursor = 0;
    bool ok = true;
    while (cursor < length) {
        const ssize_t count = write(descriptor, data + cursor, length - cursor);
        if (count <= 0) {
            ok = false;
            break;
        }
        cursor += static_cast<size_t>(count);
    }
    if (ok && fsync(descriptor) != 0) ok = false;
    if (close(descriptor) != 0) ok = false;
    if (!ok) unlink(path.c_str());
    return ok;
}

int fail(const char *message) {
    std::fprintf(stderr, "factory_state_tool: %s\n", message);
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
    uint64_t minimum_secure_version_64 = 0;
    uint64_t installed_software_version = 0;
    if (!parseUnsigned64(arguments["--board-epoch"], board_epoch) ||
        !parseUnsigned64(arguments["--minimum-secure-version"],
                         minimum_secure_version_64) ||
        minimum_secure_version_64 > UINT32_MAX ||
        !parseUnsigned64(arguments["--installed-software-version"],
                         installed_software_version)) {
        return fail("invalid nonzero version or epoch");
    }

    PersistentState state = {};
    PersistentStateGuard state_guard(state);
    initializeEmptyState(state, board_epoch);
    state.board_revision = 1;
    auto &provisioning = state.provisioning;

    uint8_t board_id[16] = {};
    uint8_t board_identity_private[32] = {};
    uint8_t board_identity_public[65] = {};
    uint8_t board_identity_fingerprint[32] = {};
    uint8_t ota_public[65] = {};
    uint8_t pairing_credential_id[16] = {};
    uint8_t claim_code[16] = {};
    uint8_t wifi_security2_salt[kPersistentWifiSecurity2SaltBytes] = {};
    uint8_t wifi_security2_verifier[kPersistentWifiSecurity2VerifierBytes] = {};
    SensitiveInputGuard sensitive_input_guard(
        board_identity_private, sizeof(board_identity_private),
        claim_code, sizeof(claim_code),
        wifi_security2_verifier, sizeof(wifi_security2_verifier));

    bool inputs_ok =
        readExact(arguments["--board-id"], board_id) &&
        readExact(arguments["--board-identity-private"], board_identity_private) &&
        readExact(arguments["--board-identity-public"], board_identity_public) &&
        readExact(arguments["--board-identity-fingerprint"],
                  board_identity_fingerprint) &&
        readExact(arguments["--ota-public-key"], ota_public) &&
        readExact(arguments["--pairing-credential-id"], pairing_credential_id) &&
        readExact(arguments["--claim-code"], claim_code) &&
        readExact(arguments["--wifi-security2-salt"], wifi_security2_salt) &&
        readExact(arguments["--wifi-security2-verifier"], wifi_security2_verifier);
    if (!inputs_ok || !bytesNonzero(board_id, sizeof(board_id)) ||
        !bytesNonzero(pairing_credential_id, sizeof(pairing_credential_id)) ||
        !bytesNonzero(claim_code, sizeof(claim_code)) ||
        board_identity_public[0] != 0x04U || ota_public[0] != 0x04U ||
        !verifyBoardIdentity(board_identity_private, board_identity_public,
                             board_identity_fingerprint)) {
        clearPersistentState(state);
        CryptoProvider::secureZero(board_identity_private,
                                   sizeof(board_identity_private));
        CryptoProvider::secureZero(claim_code, sizeof(claim_code));
        return fail("invalid identity, pairing, OTA, or Security-2 input");
    }

    provisioning.board_identity_provisioned = true;
    std::memcpy(provisioning.board_id.bytes, board_id, sizeof(board_id));
    std::memcpy(provisioning.board_identity_private_key,
                board_identity_private, sizeof(board_identity_private));
    std::memcpy(provisioning.board_identity_public_key,
                board_identity_public, sizeof(board_identity_public));
    std::memcpy(provisioning.board_identity_fingerprint,
                board_identity_fingerprint, sizeof(board_identity_fingerprint));

    size_t tls_certificate_length = 0;
    size_t tls_private_key_length = 0;
    if (!readFile(arguments["--tls-certificate"],
                  provisioning.tls_certificate_der, 1,
                  kPersistentTlsCertificateMaximumBytes,
                  tls_certificate_length) ||
        !readFile(arguments["--tls-private-key"],
                  provisioning.tls_private_key_der, 1,
                  kPersistentTlsPrivateKeyMaximumBytes,
                  tls_private_key_length)) {
        clearPersistentState(state);
        CryptoProvider::secureZero(board_identity_private,
                                   sizeof(board_identity_private));
        CryptoProvider::secureZero(claim_code, sizeof(claim_code));
        return fail("TLS certificate or private key is missing or too large");
    }
    provisioning.tls_identity_provisioned = true;
    provisioning.tls_certificate_length =
        static_cast<uint16_t>(tls_certificate_length);
    provisioning.tls_private_key_length =
        static_cast<uint16_t>(tls_private_key_length);

    provisioning.ota_key_provisioned = true;
    std::memcpy(provisioning.ota_public_key, ota_public, sizeof(ota_public));
    provisioning.minimum_secure_version =
        static_cast<uint32_t>(minimum_secure_version_64);
    provisioning.installed_software_version = installed_software_version;

    size_t wifi_ssid_length = 0;
    size_t wifi_psk_length = 0;
    if (!readFile(arguments["--wifi-ssid"], provisioning.wifi_ssid, 1,
                  kPersistentWifiSsidMaximumBytes, wifi_ssid_length) ||
        !readFile(arguments["--wifi-psk"], provisioning.wifi_psk, 0,
                  kPersistentWifiPskMaximumBytes, wifi_psk_length)) {
        clearPersistentState(state);
        CryptoProvider::secureZero(board_identity_private,
                                   sizeof(board_identity_private));
        CryptoProvider::secureZero(claim_code, sizeof(claim_code));
        return fail("Wi-Fi SSID or password has an invalid length");
    }
    provisioning.wifi_provisioned = true;
    provisioning.wifi_ssid_length = static_cast<uint8_t>(wifi_ssid_length);
    provisioning.wifi_psk_length = static_cast<uint8_t>(wifi_psk_length);
    provisioning.wifi_security2_provisioned = true;
    provisioning.wifi_security2_salt_length =
        static_cast<uint8_t>(sizeof(wifi_security2_salt));
    provisioning.wifi_security2_verifier_length =
        static_cast<uint16_t>(sizeof(wifi_security2_verifier));
    std::memcpy(provisioning.wifi_security2_salt, wifi_security2_salt,
                sizeof(wifi_security2_salt));
    std::memcpy(provisioning.wifi_security2_verifier,
                wifi_security2_verifier, sizeof(wifi_security2_verifier));

    MemoryStore store;
    AtomicPersistentStore atomic;
    PairingClaimController pairing;
    FixedBytes<16> credential_id = {};
    std::memcpy(credential_id.bytes, pairing_credential_id,
                sizeof(pairing_credential_id));
    const LanStatus pairing_status = pairing.installClaimCode(
        state, atomic, store, credential_id, claim_code);
    if (pairing_status != LanStatus::Ok || !atomic.loaded() ||
        atomic.activeSlot() != 0 || store.length(0) == 0) {
        clearPersistentState(state);
        CryptoProvider::secureZero(board_identity_private,
                                   sizeof(board_identity_private));
        CryptoProvider::secureZero(claim_code, sizeof(claim_code));
        return fail("failed to build the initial atomic pairing state");
    }

    PersistentState verification = {};
    const StateCodecStatus decoded = decodePersistentState(
        store.slot(0), store.length(0), verification);
    const bool verified = decoded == StateCodecStatus::Ok &&
        verification.storage_generation == state.storage_generation &&
        verification.board_epoch == board_epoch &&
        CryptoProvider::constantTimeEqual(
            verification.provisioning.board_id.bytes, board_id, sizeof(board_id)) &&
        verification.pairing.claim_code_provisioned &&
        !verification.pairing.claim_consumed &&
        CryptoProvider::constantTimeEqual(
            verification.pairing.claim_credential_id.bytes,
            pairing_credential_id, sizeof(pairing_credential_id));
    clearPersistentState(verification);
    if (!verified || !writeExclusive(arguments["--output"],
                                     store.slot(0), store.length(0))) {
        clearPersistentState(state);
        CryptoProvider::secureZero(board_identity_private,
                                   sizeof(board_identity_private));
        CryptoProvider::secureZero(claim_code, sizeof(claim_code));
        return fail("state readback verification or exclusive output failed");
    }

    std::printf("factory_state_tool: PASS (%zu-byte protected state)\n",
                store.length(0));
    clearPersistentState(state);
    CryptoProvider::secureZero(board_identity_private,
                               sizeof(board_identity_private));
    CryptoProvider::secureZero(claim_code, sizeof(claim_code));
    CryptoProvider::secureZero(wifi_security2_verifier,
                               sizeof(wifi_security2_verifier));
    return 0;
}
