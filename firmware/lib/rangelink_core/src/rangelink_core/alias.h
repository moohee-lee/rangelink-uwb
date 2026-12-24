#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace core {

constexpr size_t kAliasMaximumBytes = 64;
constexpr size_t kAliasMaximumScalars = 32;

enum class AliasStatus : uint8_t {
    Valid = 0,
    MissingNfcAssertion,
    Empty,
    TooManyBytes,
    TooManyScalars,
    InvalidUtf8,
    EdgeWhitespace,
    ForbiddenScalar,
};

struct Alias {
    uint8_t bytes[kAliasMaximumBytes];
    uint8_t byte_length;
    uint8_t scalar_count;
    bool nfc_asserted;
};

// NFC normalization is deliberately not implemented on the embedded target.
// The authenticated sender asserts NFC and the receiver validates canonical
// UTF-8 plus the scalar/byte and forbidden-character policy.
AliasStatus assignAlias(
    Alias &output,
    const uint8_t *bytes,
    size_t byte_length,
    bool sender_asserts_nfc
);

AliasStatus validateAlias(const Alias &alias);
bool aliasesEqual(const Alias &left, const Alias &right);
void clearAlias(Alias &alias);

} // namespace core
} // namespace rangelink
