#pragma once
#include <stddef.h>
#include <stdint.h>

namespace rangelink { namespace production {
constexpr size_t kRegistrationConfigurationBytes = 58;
constexpr size_t kRegistrationConfigurationReplyBytes = 27;
// Optional, once-per-authenticated-TLS-session configuration. It is outside
// the durable registration/measurement sequence and cannot authorize a phone.
bool parseRegistrationConfiguration(const uint8_t *input, size_t length,
    const uint8_t session_nonce[16], uint8_t key[32]);
} }
