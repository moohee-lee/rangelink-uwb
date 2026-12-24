#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

constexpr size_t kCborMaximumDepth = 8;
constexpr size_t kCborMaximumContainerItems = 128;
constexpr size_t kCborMaximumDecodedItems = 512;

enum class CborStatus : uint8_t {
    Ok = 0,
    EndOfInput,
    InvalidArgument,
    Truncated,
    UnsupportedType,
    NonCanonical,
    InvalidUtf8,
    DuplicateOrUnsortedKey,
    UnexpectedType,
    ResourceLimit,
    TrailingData,
};

enum class CborMajorType : uint8_t {
    Unsigned = 0,
    Negative = 1,
    ByteString = 2,
    TextString = 3,
    Array = 4,
    Map = 5,
    Tag = 6,
    Simple = 7,
};

class CborWriter {
public:
    CborWriter(uint8_t *output, size_t capacity);

    CborStatus writeUnsigned(uint64_t value);
    CborStatus writeInteger(int64_t value);
    CborStatus writeBytes(const uint8_t *value, size_t length);
    CborStatus writeText(const char *value, size_t length);
    CborStatus writeArrayHeader(size_t count);
    CborStatus writeMapHeader(size_t count);
    CborStatus writeBoolean(bool value);
    CborStatus writeNull();
    // Appends one already deterministic CBOR value without decoding it. This
    // is used when a signed parent map must preserve an authenticated nested
    // capability document byte-for-byte.
    CborStatus writeCanonicalValue(const uint8_t *value, size_t length);

    bool ok() const;
    CborStatus status() const;
    size_t size() const;

private:
    uint8_t *output_;
    size_t capacity_;
    size_t size_;
    CborStatus status_;

    CborStatus writeHead(CborMajorType major, uint64_t value);
    CborStatus append(const uint8_t *value, size_t length);
};

class CborReader {
public:
    CborReader(const uint8_t *input, size_t length);

    CborStatus readUnsigned(uint64_t &value);
    CborStatus readInteger(int64_t &value);
    CborStatus readBytes(const uint8_t *&value, size_t &length);
    CborStatus readText(const uint8_t *&value, size_t &length);
    CborStatus readArrayHeader(size_t &count);
    CborStatus readMapHeader(size_t &count);
    CborStatus readBoolean(bool &value);
    CborStatus readNull();
    CborStatus skip();

    size_t position() const;
    size_t remaining() const;
    bool finished() const;

private:
    const uint8_t *input_;
    size_t length_;
    size_t position_;
    size_t decoded_items_;

    CborStatus readHead(CborMajorType &major, uint64_t &value);
    CborStatus skipAtDepth(size_t depth);
};

// Enforces deterministic RFC 8949 length/integer encodings, finite containers,
// unsigned and strictly increasing map keys, bounded nesting/items, valid UTF-8,
// and exactly one top-level value with no trailing bytes.
CborStatus validateCanonicalCbor(const uint8_t *input, size_t length);

} // namespace production
} // namespace rangelink
