#include "rangelink_production/registration_access.h"

#include <string.h>
#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_INTEGRATION)
#include <stdio.h>
#endif
#include "rangelink_core/fixed_types.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {
constexpr uint32_t kPasswordIterations = 100000;
constexpr uint64_t kLockoutMs = 300000;
constexpr uint8_t kMaximumFailures = 5;
constexpr size_t kSaltOffset = 12;
constexpr size_t kVerifierOffset = 28;
constexpr size_t kChecksumOffset = 60;

uint64_t generation(const uint8_t *record) {
    uint64_t value = 0;
    for (size_t i = 4; i < 12; ++i) value = (value << 8U) | record[i];
    return value;
}
bool hash(const uint8_t *bytes, size_t length, uint8_t output[32]) {
    const ByteSpan part = {bytes, length};
    return CryptoProvider::sha256(&part, 1, output) == CryptoStatus::Ok;
}
bool validRecord(const uint8_t *record) {
    uint8_t checksum[32] = {};
    const bool valid = memcmp(record, "RLA1", 4) == 0 && generation(record) != 0 &&
        hash(record, kChecksumOffset, checksum) &&
        CryptoProvider::constantTimeEqual(checksum, record + kChecksumOffset, 32);
    CryptoProvider::secureZero(checksum, sizeof(checksum));
    return valid;
}
}

RegistrationAccess::RegistrationAccess()
    : store_(nullptr), record_{}, cached_key_digest_{}, active_slot_(0),
      failures_(0), ready_(false), cached_key_(false), now_ms_(0),
      expires_at_ms_(0), locked_until_ms_(0), grant_generation_(0) {}
RegistrationAccess::~RegistrationAccess() {
    CryptoProvider::secureZero(record_, sizeof(record_));
    CryptoProvider::secureZero(cached_key_digest_, sizeof(cached_key_digest_));
}

bool RegistrationAccess::begin(RegistrationAccessStore &store) {
    closeWindow();
    store_ = &store;
    ready_ = false;
    cached_key_ = false;
    CryptoProvider::secureZero(record_, sizeof(record_));
    CryptoProvider::secureZero(cached_key_digest_, sizeof(cached_key_digest_));
    uint8_t candidate[kRegistrationAccessRecordBytes] = {};
    bool ok = true;
    for (uint8_t slot = 0; slot < 2; ++slot) {
        size_t length = 0;
        const auto status = store.readRegistrationAccess(
            slot, candidate, sizeof(candidate), length);
        if (status == RegistrationAccessStorageStatus::Empty) continue;
        if (status != RegistrationAccessStorageStatus::Ok ||
            length != sizeof(candidate) || !validRecord(candidate)) {
            ok = false;
            break;
        }
        if (generation(candidate) > generation(record_)) {
            memcpy(record_, candidate, sizeof(record_));
            active_slot_ = slot;
        } else if (generation(candidate) == generation(record_) &&
                   memcmp(candidate, record_, sizeof(record_)) != 0) {
            ok = false;
            break;
        }
    }
    CryptoProvider::secureZero(candidate, sizeof(candidate));
    ready_ = ok;
    return ok;
}

void RegistrationAccess::tick(uint64_t monotonic_ms) {
    if (monotonic_ms < now_ms_) closeWindow();
    now_ms_ = monotonic_ms;
    if (expires_at_ms_ != 0 && now_ms_ >= expires_at_ms_) closeWindow();
    if (locked_until_ms_ != 0 && now_ms_ >= locked_until_ms_) {
        locked_until_ms_ = 0;
        failures_ = 0;
    }
}

bool RegistrationAccess::matches(const uint8_t key[32]) {
    if (!configured() || key == nullptr) return false;
    uint8_t key_digest[32] = {};
    if (!hash(key, 32, key_digest)) return false;
    if (cached_key_) {
        const bool matched = CryptoProvider::constantTimeEqual(key_digest, cached_key_digest_, 32);
        CryptoProvider::secureZero(key_digest, sizeof(key_digest));
        return matched;
    }
    uint8_t verifier[32] = {};
    const bool matched = CryptoProvider::pbkdf2Sha256(key, 32, record_ + kSaltOffset, 16,
            kPasswordIterations, verifier) == CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(verifier, record_ + kVerifierOffset, 32);
    if (matched) {
        // Reuse only a successfully verified key for this loaded record. The
        // cache is RAM-only, cleared by begin(), and still subject to the
        // registration window and global failure limit in unlock().
        memcpy(cached_key_digest_, key_digest, sizeof(key_digest));
        cached_key_ = true;
    }
    CryptoProvider::secureZero(key_digest, sizeof(key_digest));
    CryptoProvider::secureZero(verifier, sizeof(verifier));
    return matched;
}

bool RegistrationAccess::configure(const uint8_t key[32]) {
    if (!ready_ || store_ == nullptr || key == nullptr) return false;
    uint8_t key_digest[32] = {};
    if (!hash(key, 32, key_digest)) return false;
    const bool same = cached_key_
        ? CryptoProvider::constantTimeEqual(key_digest, cached_key_digest_, 32)
        : matches(key);
#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_INTEGRATION)
    printf("[RANGELINK][INTEGRATION] KDF configured_same=%u\n", same ? 1U : 0U);
#endif
    bool ok = same;
    if (!same) {
        closeWindow();
        uint8_t candidate[kRegistrationAccessRecordBytes] = {};
        uint8_t observed[kRegistrationAccessRecordBytes] = {};
        memcpy(candidate, "RLA1", 4);
        const uint64_t previous = generation(record_);
        uint64_t next = previous + 1;
        for (size_t i = 12; i-- > 4;) {
            candidate[i] = static_cast<uint8_t>(next);
            next >>= 8U;
        }
        const uint8_t slot = active_slot_ ^ 1U;
        size_t length = 0;
        ok = previous != UINT64_MAX &&
            CryptoProvider::randomBytes(candidate + kSaltOffset, 16) == CryptoStatus::Ok &&
            CryptoProvider::pbkdf2Sha256(key, 32, candidate + kSaltOffset, 16,
                kPasswordIterations, candidate + kVerifierOffset) == CryptoStatus::Ok &&
            hash(candidate, kChecksumOffset, candidate + kChecksumOffset) &&
            store_->writeRegistrationAccess(slot, candidate, sizeof(candidate)) &&
            store_->readRegistrationAccess(slot, observed, sizeof(observed), length) ==
                RegistrationAccessStorageStatus::Ok && length == sizeof(candidate) &&
            CryptoProvider::constantTimeEqual(candidate, observed, sizeof(candidate));
        if (ok) {
            memcpy(record_, candidate, sizeof(record_));
            active_slot_ = slot;
        } else {
            // A write with an uncertain readback must not authorize a new
            // phone against either candidate until a clean reload succeeds.
            ready_ = false;
        }
        CryptoProvider::secureZero(candidate, sizeof(candidate));
        CryptoProvider::secureZero(observed, sizeof(observed));
    }
    if (ok) {
        memcpy(cached_key_digest_, key_digest, sizeof(key_digest));
        cached_key_ = true;
    }
    CryptoProvider::secureZero(key_digest, sizeof(key_digest));
    return ok;
}

bool RegistrationAccess::configured() const {
    return ready_ && generation(record_) != 0;
}
bool RegistrationAccess::windowOpen() const {
    return configured() && expires_at_ms_ != 0 && now_ms_ < expires_at_ms_;
}
void RegistrationAccess::closeWindow() { expires_at_ms_ = 0; }
bool RegistrationAccess::openWindow() {
    closeWindow();
    if (!configured() || grant_generation_ == UINT64_MAX) return false;
    ++grant_generation_;
    expires_at_ms_ = core::saturatingAddMilliseconds(now_ms_, kRegistrationWindowMs);
    return true;
}
bool RegistrationAccess::unlock(const uint8_t key[32], uint64_t &grant) {
    grant = 0;
    if (!windowOpen() || locked_until_ms_ != 0 || key == nullptr) return false;
    if (!matches(key)) {
        if (++failures_ >= kMaximumFailures) locked_until_ms_ =
            core::saturatingAddMilliseconds(now_ms_, kLockoutMs);
        return false;
    }
    failures_ = 0;
    grant = grant_generation_;
    return true;
}
bool RegistrationAccess::allows(uint64_t grant) const {
    return grant != 0 && grant == grant_generation_ && windowOpen();
}

} // namespace production
} // namespace rangelink
