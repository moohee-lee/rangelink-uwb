#pragma once
#include <stddef.h>
#include <stdint.h>
namespace rangelink { namespace production {
// A bounded DNS responder for the physical SoftAP only. No upstream traffic,
// allocation, pointer compression traversal, or arbitrary response target.
// query and reply may be the same buffer; validation precedes all writes.
size_t captiveDnsReply(const uint8_t *query, size_t length,
    const uint8_t address[4], uint8_t *reply, size_t capacity);
} }
