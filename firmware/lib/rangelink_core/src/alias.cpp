#include "rangelink_core/alias.h"

#include <string.h>

namespace rangelink {
namespace core {
namespace {

bool isContinuation(uint8_t value) {
    return (value & 0xC0U) == 0x80U;
}

// Unicode White_Space property. The list is intentionally explicit so an
// embedded build does not depend on a locale or a version-varying C library.
bool isUnicodeWhitespace(uint32_t scalar) {
    return (scalar >= 0x0009U && scalar <= 0x000DU) ||
           scalar == 0x0020U ||
           scalar == 0x0085U ||
           scalar == 0x00A0U ||
           scalar == 0x1680U ||
           (scalar >= 0x2000U && scalar <= 0x200AU) ||
           scalar == 0x2028U ||
           scalar == 0x2029U ||
           scalar == 0x202FU ||
           scalar == 0x205FU ||
           scalar == 0x3000U;
}

bool isUnicodeNoncharacter(uint32_t scalar) {
    return (scalar >= 0xFDD0U && scalar <= 0xFDEFU) ||
           (scalar & 0xFFFEU) == 0xFFFEU;
}

bool isForbiddenScalar(uint32_t scalar) {
    if (scalar <= 0x1FU || (scalar >= 0x7FU && scalar <= 0x9FU)) return true;
    if (scalar == 0x061CU || scalar == 0x200EU || scalar == 0x200FU) return true;
    if (scalar >= 0x202AU && scalar <= 0x202EU) return true;
    if (scalar == 0x2028U || scalar == 0x2029U) return true;
    if (scalar >= 0x2066U && scalar <= 0x2069U) return true;
    if (isUnicodeNoncharacter(scalar)) return true;
    return false;
}

AliasStatus decodeScalar(
    const uint8_t *bytes,
    size_t remaining,
    uint32_t &scalar,
    size_t &consumed
) {
    const uint8_t first = bytes[0];
    if (first <= 0x7FU) {
        scalar = first;
        consumed = 1;
        return AliasStatus::Valid;
    }

    if (first >= 0xC2U && first <= 0xDFU) {
        if (remaining < 2 || !isContinuation(bytes[1])) return AliasStatus::InvalidUtf8;
        scalar = (static_cast<uint32_t>(first & 0x1FU) << 6) |
                 static_cast<uint32_t>(bytes[1] & 0x3FU);
        consumed = 2;
        return AliasStatus::Valid;
    }

    if (first >= 0xE0U && first <= 0xEFU) {
        if (remaining < 3 || !isContinuation(bytes[1]) || !isContinuation(bytes[2])) {
            return AliasStatus::InvalidUtf8;
        }
        if ((first == 0xE0U && bytes[1] < 0xA0U) ||
            (first == 0xEDU && bytes[1] >= 0xA0U)) {
            return AliasStatus::InvalidUtf8;
        }
        scalar = (static_cast<uint32_t>(first & 0x0FU) << 12) |
                 (static_cast<uint32_t>(bytes[1] & 0x3FU) << 6) |
                 static_cast<uint32_t>(bytes[2] & 0x3FU);
        consumed = 3;
        return AliasStatus::Valid;
    }

    if (first >= 0xF0U && first <= 0xF4U) {
        if (remaining < 4 || !isContinuation(bytes[1]) ||
            !isContinuation(bytes[2]) || !isContinuation(bytes[3])) {
            return AliasStatus::InvalidUtf8;
        }
        if ((first == 0xF0U && bytes[1] < 0x90U) ||
            (first == 0xF4U && bytes[1] > 0x8FU)) {
            return AliasStatus::InvalidUtf8;
        }
        scalar = (static_cast<uint32_t>(first & 0x07U) << 18) |
                 (static_cast<uint32_t>(bytes[1] & 0x3FU) << 12) |
                 (static_cast<uint32_t>(bytes[2] & 0x3FU) << 6) |
                 static_cast<uint32_t>(bytes[3] & 0x3FU);
        consumed = 4;
        return AliasStatus::Valid;
    }

    return AliasStatus::InvalidUtf8;
}

AliasStatus inspectAlias(const uint8_t *bytes, size_t byte_length, size_t &scalar_count) {
    scalar_count = 0;
    size_t offset = 0;
    uint32_t final_scalar = 0;
    while (offset < byte_length) {
        uint32_t scalar = 0;
        size_t consumed = 0;
        const AliasStatus decoded = decodeScalar(bytes + offset, byte_length - offset, scalar, consumed);
        if (decoded != AliasStatus::Valid) return decoded;
        if (isForbiddenScalar(scalar)) return AliasStatus::ForbiddenScalar;
        if (scalar_count == 0 && isUnicodeWhitespace(scalar)) {
            return AliasStatus::EdgeWhitespace;
        }
        final_scalar = scalar;
        ++scalar_count;
        if (scalar_count > kAliasMaximumScalars) return AliasStatus::TooManyScalars;
        offset += consumed;
    }
    if (scalar_count == 0) return AliasStatus::Empty;
    return isUnicodeWhitespace(final_scalar)
        ? AliasStatus::EdgeWhitespace
        : AliasStatus::Valid;
}

} // namespace

void clearAlias(Alias &alias) {
    volatile uint8_t *cursor = alias.bytes;
    for (size_t index = 0; index < sizeof(alias.bytes); ++index) cursor[index] = 0;
    alias.byte_length = 0;
    alias.scalar_count = 0;
    alias.nfc_asserted = false;
}

AliasStatus assignAlias(
    Alias &output,
    const uint8_t *bytes,
    size_t byte_length,
    bool sender_asserts_nfc
) {
    clearAlias(output);
    if (!sender_asserts_nfc) return AliasStatus::MissingNfcAssertion;
    if (byte_length == 0) return AliasStatus::Empty;
    if (byte_length > kAliasMaximumBytes) return AliasStatus::TooManyBytes;
    if (bytes == nullptr) return AliasStatus::InvalidUtf8;

    size_t scalar_count = 0;
    const AliasStatus status = inspectAlias(bytes, byte_length, scalar_count);
    if (status != AliasStatus::Valid) return status;

    memcpy(output.bytes, bytes, byte_length);
    output.byte_length = static_cast<uint8_t>(byte_length);
    output.scalar_count = static_cast<uint8_t>(scalar_count);
    output.nfc_asserted = true;
    return AliasStatus::Valid;
}

AliasStatus validateAlias(const Alias &alias) {
    if (!alias.nfc_asserted) return AliasStatus::MissingNfcAssertion;
    if (alias.byte_length == 0) return AliasStatus::Empty;
    if (alias.byte_length > kAliasMaximumBytes) return AliasStatus::TooManyBytes;

    size_t scalar_count = 0;
    const AliasStatus status = inspectAlias(alias.bytes, alias.byte_length, scalar_count);
    if (status != AliasStatus::Valid) return status;
    return scalar_count == alias.scalar_count ? AliasStatus::Valid : AliasStatus::InvalidUtf8;
}

bool aliasesEqual(const Alias &left, const Alias &right) {
    return left.nfc_asserted == right.nfc_asserted &&
           left.byte_length == right.byte_length &&
           left.scalar_count == right.scalar_count &&
           memcmp(left.bytes, right.bytes, left.byte_length) == 0;
}

} // namespace core
} // namespace rangelink
