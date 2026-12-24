#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

// Shared by the authenticated hello, registration dispatcher, and the GATT
// read characteristic so those three surfaces cannot drift semantically.
bool validateProductionClientCapabilities(const uint8_t *input, size_t length);
bool encodeProductionBoardCapabilities(
    uint8_t *output,
    size_t capacity,
    size_t &output_length
);

} // namespace production
} // namespace rangelink
