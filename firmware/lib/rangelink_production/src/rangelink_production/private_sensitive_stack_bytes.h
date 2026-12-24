#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {

// Fixed stack storage for short-lived encoded secrets.  The destructor is the
// single exit-path scrub, including parser/serializer early returns.
template <size_t Capacity>
class SensitiveStackBytes final {
public:
    SensitiveStackBytes() : bytes_{} {}
    ~SensitiveStackBytes() {
        CryptoProvider::secureZero(bytes_, sizeof(bytes_));
    }

    SensitiveStackBytes(const SensitiveStackBytes &) = delete;
    SensitiveStackBytes &operator=(const SensitiveStackBytes &) = delete;

    uint8_t *data() { return bytes_; }
    const uint8_t *data() const { return bytes_; }
    constexpr size_t size() const { return sizeof(bytes_); }

private:
    uint8_t bytes_[Capacity];
};

} // namespace production
} // namespace rangelink
