#pragma once

#include <stdint.h>

#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/platform_security.h"

namespace rangelink {
namespace production {

enum class FactoryOtaNormalizationDecision : uint8_t {
    NotRequired = 0,
    AuthorizeMarkValid,
    Reject,
};

// Pure policy for the one-time factory boot_app0 UNDEFINED -> VALID
// normalization. It never treats protected minimum version as hardware-floor
// evidence and cannot authorize a floor advance.
FactoryOtaNormalizationDecision decideFactoryOtaNormalization(
    const HardwareSecurityStatus &hardware,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
);

} // namespace production
} // namespace rangelink
