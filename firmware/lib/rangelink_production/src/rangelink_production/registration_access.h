#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

constexpr size_t kRegistrationAccessRecordBytes = 92;
constexpr uint64_t kRegistrationWindowMs = 120000;

enum class RegistrationAccessStorageStatus : uint8_t { Ok, Empty, Error };

class RegistrationAccessStore {
public:
    virtual ~RegistrationAccessStore() {}
    virtual RegistrationAccessStorageStatus readRegistrationAccess(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) = 0;
    virtual bool writeRegistrationAccess(
        uint8_t slot, const uint8_t *input, size_t length) = 0;
};

// Owned by the normal runtime task. Password-derived keys arrive only through
// the authenticated LAN or encrypted BLE channel. Neither raw passwords nor
// reusable input keys are retained in NVS. Existing phone authorizations are
// deliberately independent of this gate for NEW registrations.
class RegistrationAccess final {
public:
    RegistrationAccess();
    ~RegistrationAccess();
    bool begin(RegistrationAccessStore &store);
    void tick(uint64_t monotonic_ms);
    bool configure(const uint8_t key[32]);
    bool openWindow();
    void closeWindow();
    bool windowOpen() const;
    bool configured() const;
    bool unlock(const uint8_t key[32], uint64_t &grant);
    bool allows(uint64_t grant) const;

private:
    bool matches(const uint8_t key[32]);
    RegistrationAccessStore *store_;
    uint8_t record_[kRegistrationAccessRecordBytes];
    uint8_t cached_key_digest_[32];
    uint8_t active_slot_;
    uint8_t failures_;
    bool ready_;
    bool cached_key_;
    uint64_t now_ms_;
    uint64_t expires_at_ms_;
    uint64_t locked_until_ms_;
    uint64_t grant_generation_;
};

} // namespace production
} // namespace rangelink
