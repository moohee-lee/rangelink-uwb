#pragma once

#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {

// One server-owned outbound buffer; no per-connection allocation or secret cache.
constexpr size_t kBoardIdentityRecordBytes = 2304;
bool buildBoardIdentityResult(
    const PersistentProvisioning &provisioning, bool registration_window_open,
    const uint8_t *request, size_t request_length,
    uint8_t *response, size_t capacity, size_t &response_length
);

} // namespace production
} // namespace rangelink
