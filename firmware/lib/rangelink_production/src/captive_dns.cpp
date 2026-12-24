#include "rangelink_production/captive_dns.h"
#include <string.h>
namespace rangelink { namespace production {
size_t captiveDnsReply(const uint8_t *query, size_t length,
    const uint8_t address[4], uint8_t *reply, size_t capacity) {
    if (!query || !address || !reply || length < 17 || length > 512 ||
        (query[2] & 0xFEU) != 0 || query[4] != 0 || query[5] != 1 ||
        query[6] != 0 || query[7] != 0 || query[8] != 0 || query[9] != 0) return 0;
    size_t end = 12;
    while (end < length && query[end] != 0) {
        const size_t label = query[end++];
        if (label > 63 || label > length - end || end + label - 12 > 254) return 0;
        end += label;
    }
    if (end >= length || length - end < 5) return 0;
    ++end;
    const bool answer = query[end] == 0 && query[end + 1] == 1;
    if (query[end + 2] != 0 || query[end + 3] != 1) return 0;
    end += 4;
    const size_t size = end + (answer ? 16 : 0);
    if (size > capacity) return 0;
    const uint8_t flags = 0x84U | (query[2] & 1U);
    memmove(reply, query, end);
    reply[2] = flags;
    reply[3] = 0;
    memset(reply + 6, 0, 6);
    reply[7] = answer ? 1 : 0;
    if (answer) {
        const uint8_t header[12] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4};
        memcpy(reply + end, header, sizeof(header));
        memcpy(reply + end + sizeof(header), address, 4);
    }
    return size;
}
} }
