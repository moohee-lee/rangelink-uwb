#include "rangelink_production/failure_journal.h"

#if defined(RANGELINK_INTEGRATION)
#include <string.h>

namespace rangelink {
namespace production {
namespace diagnostic {

uint32_t checksum(const void *data, size_t length) {
    const uint8_t *bytes = static_cast<const uint8_t *>(data);
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t index = 0; index < length; ++index) {
        crc ^= bytes[index];
        for (unsigned bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1U) ^ (0xEDB88320U & (0U - (crc & 1U)));
        }
    }
    return ~crc;
}

void seal(Snapshot &value) {
    value.magic = kSnapshotMagic;
    value.checksum = checksum(&value, offsetof(Snapshot, checksum));
}

bool valid(const Snapshot &value, uint32_t expected_boot) {
    return value.magic == kSnapshotMagic && value.boot == expected_boot &&
        value.checksum == checksum(&value, offsetof(Snapshot, checksum));
}

bool valid(const Journal &value) {
    if (value.magic != kJournalMagic || value.count > kBootCapacity ||
        value.count > value.sequence ||
        value.checksum != checksum(&value, offsetof(Journal, checksum))) return false;
    for (size_t index = 0; index < value.count; ++index) {
        const BootRecord &row = value.rows[index];
        if (row.sequence != value.sequence - value.count + index + 1U ||
            row.previous_valid > 1U ||
            (row.previous_valid && !valid(row.previous, row.sequence - 1U))) return false;
    }
    return true;
}

void initialize(Journal &value) {
    memset(&value, 0, sizeof(value));
    value.magic = kJournalMagic;
    value.checksum = checksum(&value, offsetof(Journal, checksum));
}

bool append(Journal &value, uint32_t reset_reason, const Snapshot *previous) {
    if (!valid(value) || value.sequence == UINT32_MAX) return false;
    BootRecord next = {};
    next.sequence = value.sequence + 1U;
    next.reset_reason = reset_reason;
    if (previous != nullptr && valid(*previous, value.sequence)) {
        next.previous_valid = 1U;
        next.previous = *previous;
    }
    if (value.count == kBootCapacity) {
        memmove(value.rows, value.rows + 1, (kBootCapacity - 1U) * sizeof(BootRecord));
    } else {
        ++value.count;
    }
    value.rows[value.count - 1U] = next;
    // ESP-IDF reset reasons: panic and watchdogs 4..7; brownout 9.
    // Keep this evidence even after later power-on / deliberate software boots.
    if ((reset_reason >= 4U && reset_reason <= 7U) || reset_reason == 9U) {
        value.last_abnormal = next;
    }
    value.sequence = next.sequence;
    value.checksum = checksum(&value, offsetof(Journal, checksum));
    return true;
}

}  // namespace diagnostic
}  // namespace production
}  // namespace rangelink
#endif
