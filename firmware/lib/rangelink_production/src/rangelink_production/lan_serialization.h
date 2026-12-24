#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/lan_control.h"
#include "rangelink_production/lan_receipt_journal.h"
#include "rangelink_production/pairing.h"
#include "rangelink_production/platform_uwb.h"

namespace rangelink {
namespace production {

struct LanOutboundEnvelope {
    uint8_t protocol_minor;
    LanMessageType type;
    core::RequestId message_id;
    bool has_correlation_id;
    core::RequestId correlation_id;
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> pairing_credential_id;
    uint32_t key_id;
    uint64_t epoch;
    uint64_t sequence;
    core::FixedBytes<16> session_nonce;
    uint64_t sent_at_ms;
    uint64_t expires_at_ms;
};

struct LanHelloResultNegotiation {
    LanSupportedProtocol supported_protocol;
    bool has_selected_protocol;
    uint8_t selected_minor;
    uint64_t receipt_epoch;
    bool has_upgrade_transition;
    LanUpgradeTransitionDescriptor upgrade_transition;
    LanMinorTransitionState transition_state;
};

struct LanSnapshotReceipts {
    uint64_t receipt_epoch;
    uint64_t receipt_generation;
    uint8_t receipt_count;
    LanReceiptResolution
        receipts[kProductionLanMaximumReconcileIntents];
};

struct LanRangingEventPayload {
    core::RequestId record_id;
    core::RequestId event_id;
    core::FixedBytes<16> registration_id;
    core::DeviceId device_id;
    uint32_t credential_generation;
    uint64_t status_generation;
    uint64_t board_revision;
    uint32_t policy_revision;
    uint64_t sample_sequence;
    int32_t distance_mm;
    uint8_t quality;
    uint64_t measured_at_ms;
    bool present;
};

struct LanSessionIdentityStrings {
    bool valid;
    char board_id[23];
    char pairing_credential_id[23];
    char session_nonce[23];
};

struct LanRecordIdentityStrings {
    bool valid;
    char record_id[37];
    char registration_id[23];
    char device_id[23];
};

struct Role1MigrationTerminalResult;

LanStatus serializePairingClaimResult(
    const LanOutboundEnvelope &envelope,
    const PairingClaimResult &result,
    const core::FixedBytes<16> &challenge_nonce,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeHelloResult(
    const LanOutboundEnvelope &envelope,
    const core::FixedBytes<16> &challenge_nonce,
    uint64_t board_revision,
    uint64_t pairing_credential_generation,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeHelloResultNegotiated(
    const LanOutboundEnvelope &envelope,
    const core::FixedBytes<16> &challenge_nonce,
    uint64_t board_revision,
    uint64_t pairing_credential_generation,
    const LanHelloResultNegotiation &negotiation,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

// Borrowed only during synchronous serialization by the LAN owner. The radio
// task never writes these samples: it publishes through the locked mailbox.
struct LanRangingBatchItem {
    const ProductionUwbEvent *sample;
    const PersistentRegistration *registration;
    const LanRecordIdentityStrings *identity;
    uint64_t sample_sequence;
};

LanStatus serializeRangingBatch(
    const LanOutboundEnvelope &envelope,
    const LanSessionIdentityStrings &session_identity,
    const LanRangingBatchItem *items, size_t count,
    uint8_t *output, size_t capacity, size_t &length
);

LanStatus serializeSnapshot(
    const LanOutboundEnvelope &envelope,
    const PersistentState &state,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeSnapshotWithReceipts(
    const LanOutboundEnvelope &envelope,
    const PersistentState &state,
    const LanSnapshotReceipts *receipts,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeRegistrationResult(
    const LanOutboundEnvelope &envelope,
    const LanRegistrationDecisionRequest &request,
    const LanControlOutcome &outcome,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeThresholdResult(
    const LanOutboundEnvelope &envelope,
    const LanThresholdSetRequest &request,
    const LanControlOutcome &outcome,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeRangingEvent(
    const LanOutboundEnvelope &envelope,
    const LanRangingEventPayload &event,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeRangingEvent(
    const LanOutboundEnvelope &envelope,
    const LanRangingEventPayload &event,
    const LanSessionIdentityStrings &session_identity,
    const LanRecordIdentityStrings &record_identity,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeHeartbeat(
    const LanOutboundEnvelope &envelope,
    uint64_t board_revision,
    uint64_t uptime_ms,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeControllerRotationResult(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &rotation_id,
    const uint8_t rotation_hash[32],
    const ControllerCredentialAuthority &active,
    ControllerRotationPhase phase,
    uint8_t *output,
    size_t capacity,
    size_t &length
);
LanStatus serializeTlsIdentityRotationResult(
    const LanOutboundEnvelope &envelope,
    const TlsIdentityRotationRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeOwnerRecoveryChallengeResult(
    const LanOutboundEnvelope &envelope,
    const core::FixedBytes<16> &challenge_request_nonce,
    const OwnerRecoveryRecord &window,
    const ControllerCredentialAuthority &current_controller,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeOwnerRecoveryAuthorizeResult(
    const LanOutboundEnvelope &envelope,
    const OwnerRecoveryRecord &authorized,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeLanError(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &failed_message_id,
    const char *error_code,
    bool retryable,
    const char *safe_detail,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeMigrationReady(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &campaign_operation_id,
    const core::RequestId &attempt_operation_id,
    uint16_t maximum_chunk_bytes,
    bool transfer_required,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeMigrationResult(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &campaign_operation_id,
    const Role1MigrationTerminalResult &result,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

LanStatus serializeMigrationCutoverResult(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &campaign_operation_id,
    bool already_staged,
    uint8_t *output,
    size_t capacity,
    size_t &length
);

} // namespace production
} // namespace rangelink
