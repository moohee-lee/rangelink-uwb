#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

// Synchronous authorization barrier owned by the production state-owner task.
// A terminal control result or session-stop acknowledgement must not be
// returned until the corresponding ranging material has been removed and any
// active RF operation using it has stopped.
class RangingAuthorizationTerminator {
public:
    virtual ~RangingAuthorizationTerminator() = default;
    virtual bool stopAndZeroizeRecord(uint8_t record_index) = 0;
};

// Fail-closed global barrier for trust loss. Every desired record is visited
// even after a timeout so software copies are scrubbed while the first failed
// hardware acknowledgement keeps the emergency-stop latch asserted.
inline bool stopAndZeroizeAllRangingRecords(
    RangingAuthorizationTerminator &terminator,
    size_t record_count
) {
    constexpr size_t kIndexCapacity = static_cast<size_t>(UINT8_MAX) + 1U;
    if (record_count > kIndexCapacity) return false;
    bool stopped = true;
    for (size_t index = 0; index < record_count; ++index) {
        if (!terminator.stopAndZeroizeRecord(static_cast<uint8_t>(index))) {
            stopped = false;
        }
    }
    return stopped;
}

} // namespace production
} // namespace rangelink
