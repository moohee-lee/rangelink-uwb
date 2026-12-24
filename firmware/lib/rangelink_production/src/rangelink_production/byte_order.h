#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

inline uint16_t readBe16(const uint8_t *value) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(value[0]) << 8) |
        static_cast<uint16_t>(value[1])
    );
}

inline uint32_t readBe32(const uint8_t *value) {
    return (static_cast<uint32_t>(value[0]) << 24) |
           (static_cast<uint32_t>(value[1]) << 16) |
           (static_cast<uint32_t>(value[2]) << 8) |
           static_cast<uint32_t>(value[3]);
}

inline uint64_t readBe64(const uint8_t *value) {
    uint64_t result = 0;
    for (size_t index = 0; index < 8; ++index) {
        result = (result << 8) | static_cast<uint64_t>(value[index]);
    }
    return result;
}

inline uint16_t readLe16(const uint8_t *value) {
    return static_cast<uint16_t>(value[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(value[1]) << 8);
}

inline uint32_t readLe32(const uint8_t *value) {
    return static_cast<uint32_t>(value[0]) |
           (static_cast<uint32_t>(value[1]) << 8) |
           (static_cast<uint32_t>(value[2]) << 16) |
           (static_cast<uint32_t>(value[3]) << 24);
}

inline uint64_t readLe64(const uint8_t *value) {
    uint64_t result = 0;
    for (size_t index = 0; index < 8; ++index) {
        result |= static_cast<uint64_t>(value[index]) << (index * 8U);
    }
    return result;
}

inline void writeBe16(uint8_t *target, uint16_t value) {
    target[0] = static_cast<uint8_t>(value >> 8);
    target[1] = static_cast<uint8_t>(value);
}

inline void writeBe32(uint8_t *target, uint32_t value) {
    target[0] = static_cast<uint8_t>(value >> 24);
    target[1] = static_cast<uint8_t>(value >> 16);
    target[2] = static_cast<uint8_t>(value >> 8);
    target[3] = static_cast<uint8_t>(value);
}

inline void writeBe64(uint8_t *target, uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        target[7U - index] = static_cast<uint8_t>(value >> (index * 8U));
    }
}

inline void writeLe16(uint8_t *target, uint16_t value) {
    target[0] = static_cast<uint8_t>(value);
    target[1] = static_cast<uint8_t>(value >> 8);
}

inline void writeLe32(uint8_t *target, uint32_t value) {
    target[0] = static_cast<uint8_t>(value);
    target[1] = static_cast<uint8_t>(value >> 8);
    target[2] = static_cast<uint8_t>(value >> 16);
    target[3] = static_cast<uint8_t>(value >> 24);
}

inline void writeLe64(uint8_t *target, uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        target[index] = static_cast<uint8_t>(value >> (index * 8U));
    }
}

inline bool rangesOverlap(size_t offset, size_t length, size_t capacity) {
    return offset <= capacity && length <= capacity - offset;
}

} // namespace production
} // namespace rangelink
