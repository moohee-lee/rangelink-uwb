#include "rangelink_production/cbor.h"

#include <limits.h>
#include <string.h>

#include "rangelink_production/byte_order.h"

namespace rangelink {
namespace production {
namespace {

bool isContinuation(uint8_t value) {
    return (value & 0xC0U) == 0x80U;
}

bool validateUtf8(const uint8_t *bytes, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        const uint8_t first = bytes[offset];
        size_t consumed = 0;
        if (first <= 0x7FU) {
            consumed = 1;
        } else if (first >= 0xC2U && first <= 0xDFU) {
            if (length - offset < 2 || !isContinuation(bytes[offset + 1U])) return false;
            consumed = 2;
        } else if (first >= 0xE0U && first <= 0xEFU) {
            if (length - offset < 3 || !isContinuation(bytes[offset + 1U]) ||
                !isContinuation(bytes[offset + 2U])) {
                return false;
            }
            if ((first == 0xE0U && bytes[offset + 1U] < 0xA0U) ||
                (first == 0xEDU && bytes[offset + 1U] >= 0xA0U)) {
                return false;
            }
            consumed = 3;
        } else if (first >= 0xF0U && first <= 0xF4U) {
            if (length - offset < 4 || !isContinuation(bytes[offset + 1U]) ||
                !isContinuation(bytes[offset + 2U]) ||
                !isContinuation(bytes[offset + 3U])) {
                return false;
            }
            if ((first == 0xF0U && bytes[offset + 1U] < 0x90U) ||
                (first == 0xF4U && bytes[offset + 1U] > 0x8FU)) {
                return false;
            }
            consumed = 4;
        } else {
            return false;
        }
        offset += consumed;
    }
    return true;
}

CborStatus decodeHead(
    const uint8_t *input,
    size_t length,
    size_t &position,
    CborMajorType &major,
    uint64_t &value
) {
    if (position >= length) return CborStatus::EndOfInput;
    const uint8_t initial = input[position++];
    major = static_cast<CborMajorType>(initial >> 5);
    const uint8_t additional = static_cast<uint8_t>(initial & 0x1FU);
    if (additional < 24U) {
        value = additional;
        return CborStatus::Ok;
    }

    size_t width = 0;
    switch (additional) {
        case 24:
            width = 1;
            break;
        case 25:
            width = 2;
            break;
        case 26:
            width = 4;
            break;
        case 27:
            width = 8;
            break;
        default:
            return CborStatus::UnsupportedType;
    }
    if (width > length - position) return CborStatus::Truncated;
    value = 0;
    for (size_t index = 0; index < width; ++index) {
        value = (value << 8) | input[position + index];
    }
    position += width;
    if ((width == 1 && value < 24U) ||
        (width == 2 && value <= UINT8_MAX) ||
        (width == 4 && value <= UINT16_MAX) ||
        (width == 8 && value <= UINT32_MAX)) {
        return CborStatus::NonCanonical;
    }
    return CborStatus::Ok;
}

CborStatus validateItem(
    const uint8_t *input,
    size_t length,
    size_t &position,
    size_t depth,
    size_t &decoded_items
) {
    // Iterative for the same reason as CborReader::skipAtDepth: a reachable
    // recursion has no static worst-case frame, so the production stack gate
    // rejects it.  Every limit, ordering rule, item accounting step and status
    // code below is the one the recursive version used.
    struct Container {
        uint64_t remaining;
        uint64_t previous_key;
        bool is_map;
        bool has_previous_key;
    };
    Container open[kCborMaximumDepth + 1U] = {};
    size_t open_count = 0;
    size_t current_depth = depth;
    bool item_pending = true;

    while (true) {
        if (item_pending) {
            if (current_depth > kCborMaximumDepth ||
                decoded_items >= kCborMaximumDecodedItems) {
                return CborStatus::ResourceLimit;
            }
            ++decoded_items;
            CborMajorType major = CborMajorType::Unsigned;
            uint64_t value = 0;
            CborStatus status =
                decodeHead(input, length, position, major, value);
            if (status != CborStatus::Ok) return status;
            item_pending = false;

            if (major == CborMajorType::Unsigned ||
                major == CborMajorType::Negative) {
                continue;
            }
            if (major == CborMajorType::ByteString ||
                major == CborMajorType::TextString) {
                if (value > length - position) return CborStatus::Truncated;
                if (major == CborMajorType::TextString &&
                    !validateUtf8(input + position, static_cast<size_t>(value))) {
                    return CborStatus::InvalidUtf8;
                }
                position += static_cast<size_t>(value);
                continue;
            }
            if (major == CborMajorType::Array || major == CborMajorType::Map) {
                if (value > kCborMaximumContainerItems) {
                    return CborStatus::ResourceLimit;
                }
                if (open_count >= kCborMaximumDepth + 1U) {
                    return CborStatus::ResourceLimit;
                }
                open[open_count].remaining = value;
                open[open_count].previous_key = 0;
                open[open_count].is_map = major == CborMajorType::Map;
                open[open_count].has_previous_key = false;
                ++open_count;
                ++current_depth;
                continue;
            }
            if (major == CborMajorType::Simple) {
                if (value == 20U || value == 21U || value == 22U) continue;
                return CborStatus::UnsupportedType;
            }
            return CborStatus::UnsupportedType;
        }

        if (open_count == 0) return CborStatus::Ok;
        Container &container = open[open_count - 1U];
        if (container.remaining == 0) {
            --open_count;
            --current_depth;
            continue;
        }
        --container.remaining;
        if (container.is_map) {
            CborMajorType key_major = CborMajorType::Unsigned;
            uint64_t key = 0;
            CborStatus status =
                decodeHead(input, length, position, key_major, key);
            if (status != CborStatus::Ok) return status;
            ++decoded_items;
            if (decoded_items > kCborMaximumDecodedItems) {
                return CborStatus::ResourceLimit;
            }
            if (key_major != CborMajorType::Unsigned) {
                return CborStatus::UnexpectedType;
            }
            if (container.has_previous_key && key <= container.previous_key) {
                return CborStatus::DuplicateOrUnsortedKey;
            }
            container.previous_key = key;
            container.has_previous_key = true;
        }
        item_pending = true;
    }
}

} // namespace

CborWriter::CborWriter(uint8_t *output, size_t capacity)
    : output_(output), capacity_(capacity), size_(0), status_(CborStatus::Ok) {
    if (output == nullptr && capacity != 0) status_ = CborStatus::InvalidArgument;
}

CborStatus CborWriter::append(const uint8_t *value, size_t length) {
    if (status_ != CborStatus::Ok) return status_;
    if ((value == nullptr && length != 0) || length > capacity_ - size_) {
        status_ = length > capacity_ - size_
            ? CborStatus::ResourceLimit
            : CborStatus::InvalidArgument;
        return status_;
    }
    if (length != 0) memcpy(output_ + size_, value, length);
    size_ += length;
    return CborStatus::Ok;
}

CborStatus CborWriter::writeHead(CborMajorType major, uint64_t value) {
    uint8_t encoded[9] = {};
    size_t length = 1;
    const uint8_t major_bits = static_cast<uint8_t>(major) << 5;
    if (value < 24U) {
        encoded[0] = static_cast<uint8_t>(major_bits | value);
    } else if (value <= UINT8_MAX) {
        encoded[0] = static_cast<uint8_t>(major_bits | 24U);
        encoded[1] = static_cast<uint8_t>(value);
        length = 2;
    } else if (value <= UINT16_MAX) {
        encoded[0] = static_cast<uint8_t>(major_bits | 25U);
        writeBe16(encoded + 1, static_cast<uint16_t>(value));
        length = 3;
    } else if (value <= UINT32_MAX) {
        encoded[0] = static_cast<uint8_t>(major_bits | 26U);
        writeBe32(encoded + 1, static_cast<uint32_t>(value));
        length = 5;
    } else {
        encoded[0] = static_cast<uint8_t>(major_bits | 27U);
        writeBe64(encoded + 1, value);
        length = 9;
    }
    return append(encoded, length);
}

CborStatus CborWriter::writeUnsigned(uint64_t value) {
    return writeHead(CborMajorType::Unsigned, value);
}

CborStatus CborWriter::writeInteger(int64_t value) {
    if (value >= 0) return writeUnsigned(static_cast<uint64_t>(value));
    return writeHead(CborMajorType::Negative, static_cast<uint64_t>(-(value + 1)));
}

CborStatus CborWriter::writeBytes(const uint8_t *value, size_t length) {
    CborStatus status = writeHead(CborMajorType::ByteString, length);
    return status == CborStatus::Ok ? append(value, length) : status;
}

CborStatus CborWriter::writeText(const char *value, size_t length) {
    if (value == nullptr && length != 0) return CborStatus::InvalidArgument;
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(value);
    if (!validateUtf8(bytes, length)) return CborStatus::InvalidUtf8;
    CborStatus status = writeHead(CborMajorType::TextString, length);
    return status == CborStatus::Ok ? append(bytes, length) : status;
}

CborStatus CborWriter::writeArrayHeader(size_t count) {
    if (count > kCborMaximumContainerItems) return CborStatus::ResourceLimit;
    return writeHead(CborMajorType::Array, count);
}

CborStatus CborWriter::writeMapHeader(size_t count) {
    if (count > kCborMaximumContainerItems) return CborStatus::ResourceLimit;
    return writeHead(CborMajorType::Map, count);
}

CborStatus CborWriter::writeBoolean(bool value) {
    const uint8_t encoded = static_cast<uint8_t>(value ? 0xF5U : 0xF4U);
    return append(&encoded, 1);
}

CborStatus CborWriter::writeNull() {
    const uint8_t encoded = 0xF6U;
    return append(&encoded, 1);
}

CborStatus CborWriter::writeCanonicalValue(const uint8_t *value, size_t length) {
    if (status_ != CborStatus::Ok) return status_;
    if (value == nullptr || length == 0) {
        status_ = CborStatus::InvalidArgument;
        return status_;
    }
    const CborStatus validated = validateCanonicalCbor(value, length);
    if (validated != CborStatus::Ok) {
        status_ = validated;
        return status_;
    }
    return append(value, length);
}

bool CborWriter::ok() const { return status_ == CborStatus::Ok; }
CborStatus CborWriter::status() const { return status_; }
size_t CborWriter::size() const { return size_; }

CborReader::CborReader(const uint8_t *input, size_t length)
    : input_(input), length_(length), position_(0), decoded_items_(0) {}

CborStatus CborReader::readHead(CborMajorType &major, uint64_t &value) {
    if (input_ == nullptr && length_ != 0) return CborStatus::InvalidArgument;
    if (decoded_items_ >= kCborMaximumDecodedItems) return CborStatus::ResourceLimit;
    ++decoded_items_;
    return decodeHead(input_, length_, position_, major, value);
}

CborStatus CborReader::readUnsigned(uint64_t &value) {
    CborMajorType major = CborMajorType::Unsigned;
    CborStatus status = readHead(major, value);
    if (status != CborStatus::Ok) return status;
    return major == CborMajorType::Unsigned ? CborStatus::Ok : CborStatus::UnexpectedType;
}

CborStatus CborReader::readInteger(int64_t &value) {
    CborMajorType major = CborMajorType::Unsigned;
    uint64_t encoded = 0;
    CborStatus status = readHead(major, encoded);
    if (status != CborStatus::Ok) return status;
    if (major == CborMajorType::Unsigned) {
        if (encoded > static_cast<uint64_t>(INT64_MAX)) return CborStatus::ResourceLimit;
        value = static_cast<int64_t>(encoded);
        return CborStatus::Ok;
    }
    if (major != CborMajorType::Negative || encoded > static_cast<uint64_t>(INT64_MAX)) {
        return CborStatus::UnexpectedType;
    }
    value = -1 - static_cast<int64_t>(encoded);
    return CborStatus::Ok;
}

CborStatus CborReader::readBytes(const uint8_t *&value, size_t &length) {
    CborMajorType major = CborMajorType::Unsigned;
    uint64_t encoded_length = 0;
    CborStatus status = readHead(major, encoded_length);
    if (status != CborStatus::Ok) return status;
    if (major != CborMajorType::ByteString) return CborStatus::UnexpectedType;
    if (encoded_length > length_ - position_) return CborStatus::Truncated;
    value = input_ + position_;
    length = static_cast<size_t>(encoded_length);
    position_ += length;
    return CborStatus::Ok;
}

CborStatus CborReader::readText(const uint8_t *&value, size_t &length) {
    CborMajorType major = CborMajorType::Unsigned;
    uint64_t encoded_length = 0;
    CborStatus status = readHead(major, encoded_length);
    if (status != CborStatus::Ok) return status;
    if (major != CborMajorType::TextString) return CborStatus::UnexpectedType;
    if (encoded_length > length_ - position_) return CborStatus::Truncated;
    value = input_ + position_;
    length = static_cast<size_t>(encoded_length);
    if (!validateUtf8(value, length)) return CborStatus::InvalidUtf8;
    position_ += length;
    return CborStatus::Ok;
}

CborStatus CborReader::readArrayHeader(size_t &count) {
    CborMajorType major = CborMajorType::Unsigned;
    uint64_t encoded_count = 0;
    CborStatus status = readHead(major, encoded_count);
    if (status != CborStatus::Ok) return status;
    if (major != CborMajorType::Array) return CborStatus::UnexpectedType;
    if (encoded_count > kCborMaximumContainerItems) return CborStatus::ResourceLimit;
    count = static_cast<size_t>(encoded_count);
    return CborStatus::Ok;
}

CborStatus CborReader::readMapHeader(size_t &count) {
    CborMajorType major = CborMajorType::Unsigned;
    uint64_t encoded_count = 0;
    CborStatus status = readHead(major, encoded_count);
    if (status != CborStatus::Ok) return status;
    if (major != CborMajorType::Map) return CborStatus::UnexpectedType;
    if (encoded_count > kCborMaximumContainerItems) return CborStatus::ResourceLimit;
    count = static_cast<size_t>(encoded_count);
    return CborStatus::Ok;
}

CborStatus CborReader::readBoolean(bool &value) {
    CborMajorType major = CborMajorType::Unsigned;
    uint64_t encoded = 0;
    CborStatus status = readHead(major, encoded);
    if (status != CborStatus::Ok) return status;
    if (major != CborMajorType::Simple || (encoded != 20U && encoded != 21U)) {
        return CborStatus::UnexpectedType;
    }
    value = encoded == 21U;
    return CborStatus::Ok;
}

CborStatus CborReader::readNull() {
    CborMajorType major = CborMajorType::Unsigned;
    uint64_t encoded = 0;
    CborStatus status = readHead(major, encoded);
    if (status != CborStatus::Ok) return status;
    return major == CborMajorType::Simple && encoded == 22U
        ? CborStatus::Ok
        : CborStatus::UnexpectedType;
}

// Iterative container walk.  This used to recurse once per nesting level, which
// makes a static worst-case stack bound impossible to prove: the production
// stack gate reports any reachable recursion as a hard error because the frame
// cost becomes input-dependent.  The traversal is unchanged, including the exact
// depth limit, container item limit, map key ordering rule and every status
// code; only the nesting state moved into a fixed array whose size is decided at
// compile time by `kCborMaximumDepth`.
CborStatus CborReader::skipAtDepth(size_t depth) {
    struct Container {
        uint64_t remaining;
        uint64_t previous_key;
        bool is_map;
        bool has_previous;
    };
    // A container may still be opened while `depth == kCborMaximumDepth`; its
    // children are then rejected by the entry check below, so one slot per
    // admissible depth plus that final container is exact.
    Container open[kCborMaximumDepth + 1U] = {};
    size_t open_count = 0;
    size_t current_depth = depth;
    bool item_pending = true;

    while (true) {
        if (item_pending) {
            if (current_depth > kCborMaximumDepth) return CborStatus::ResourceLimit;
            CborMajorType major = CborMajorType::Unsigned;
            uint64_t value = 0;
            CborStatus status = readHead(major, value);
            if (status != CborStatus::Ok) return status;
            item_pending = false;

            if (major == CborMajorType::Unsigned || major == CborMajorType::Negative) {
                continue;
            }
            if (major == CborMajorType::ByteString ||
                major == CborMajorType::TextString) {
                if (value > length_ - position_) return CborStatus::Truncated;
                if (major == CborMajorType::TextString &&
                    !validateUtf8(input_ + position_, static_cast<size_t>(value))) {
                    return CborStatus::InvalidUtf8;
                }
                position_ += static_cast<size_t>(value);
                continue;
            }
            if (major == CborMajorType::Array || major == CborMajorType::Map) {
                if (value > kCborMaximumContainerItems) {
                    return CborStatus::ResourceLimit;
                }
                // `open_count` can never exceed the array bound: it only grows
                // after the entry check above accepted `current_depth`.
                if (open_count >= kCborMaximumDepth + 1U) {
                    return CborStatus::ResourceLimit;
                }
                open[open_count].remaining = value;
                open[open_count].previous_key = 0;
                open[open_count].is_map = major == CborMajorType::Map;
                open[open_count].has_previous = false;
                ++open_count;
                ++current_depth;
                continue;
            }
            if (major == CborMajorType::Simple &&
                (value == 20U || value == 21U || value == 22U)) {
                continue;
            }
            return CborStatus::UnsupportedType;
        }

        if (open_count == 0) return CborStatus::Ok;
        Container &container = open[open_count - 1U];
        if (container.remaining == 0) {
            --open_count;
            --current_depth;
            continue;
        }
        --container.remaining;
        if (container.is_map) {
            uint64_t key = 0;
            CborStatus status = readUnsigned(key);
            if (status != CborStatus::Ok) return status;
            if (container.has_previous && key <= container.previous_key) {
                return CborStatus::DuplicateOrUnsortedKey;
            }
            container.previous_key = key;
            container.has_previous = true;
        }
        item_pending = true;
    }
}

CborStatus CborReader::skip() { return skipAtDepth(0); }
size_t CborReader::position() const { return position_; }
size_t CborReader::remaining() const { return length_ - position_; }
bool CborReader::finished() const { return position_ == length_; }

CborStatus validateCanonicalCbor(const uint8_t *input, size_t length) {
    if ((input == nullptr && length != 0) || length == 0) return CborStatus::InvalidArgument;
    size_t position = 0;
    size_t decoded_items = 0;
    const CborStatus status = validateItem(input, length, position, 0, decoded_items);
    if (status != CborStatus::Ok) return status;
    return position == length ? CborStatus::Ok : CborStatus::TrailingData;
}

} // namespace production
} // namespace rangelink
