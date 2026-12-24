#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace core {

template <size_t Size>
struct FixedBytes {
    uint8_t bytes[Size];
};

typedef FixedBytes<16> DeviceId;
typedef FixedBytes<16> RequestId;
// SHA-256-sized digest supplied after authentication over the exact retry
// identity (epoch, sequence, message/request ID, and canonical body hash).
typedef FixedBytes<32> MessageFingerprint;
typedef FixedBytes<32> PublicKeyFingerprint;

template <size_t Size>
inline bool fixedBytesEqual(const FixedBytes<Size> &left, const FixedBytes<Size> &right) {
    uint8_t difference = 0;
    for (size_t index = 0; index < Size; ++index) {
        difference = static_cast<uint8_t>(difference | (left.bytes[index] ^ right.bytes[index]));
    }
    return difference == 0;
}

template <size_t Size>
inline void clearFixedBytes(FixedBytes<Size> &value) {
    volatile uint8_t *cursor = value.bytes;
    for (size_t index = 0; index < Size; ++index) cursor[index] = 0;
}

template <size_t Size>
inline bool fixedBytesAreZero(const FixedBytes<Size> &value) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < Size; ++index) aggregate |= value.bytes[index];
    return aggregate == 0;
}

inline uint64_t saturatingAddMilliseconds(uint64_t now, uint64_t duration) {
    const uint64_t maximum = UINT64_MAX;
    return duration > maximum - now ? maximum : now + duration;
}

} // namespace core
} // namespace rangelink
