#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/ble_handshake.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/psts_crypto.h"
#include "rangelink_production/ranging_authorization.h"
#include "rangelink_production/registration_access.h"

namespace rangelink {
namespace production {

class AtomicLanReceiptJournal;

class BleChannelRenewal;

constexpr uint64_t kRegistrationPendingLifetimeMs = UINT64_C(86400000);
constexpr uint64_t kRegistrationMaximumClockSkewMs = UINT64_C(120000);
constexpr uint64_t kSessionOfferLifetimeMs = UINT64_C(30000);
constexpr uint64_t kSessionStartDeadlineMs = UINT64_C(5000);
constexpr uint32_t kRegistrationStatusRetryAfterMs = 5000;
constexpr uint32_t kDefaultPresenceThresholdMm = 1500;

enum class BleApplicationStatus : uint8_t {
    Ok = 0,
    ExactDuplicate,
    InvalidArgument,
    HandshakeRequired,
    InvalidRecord,
    InvalidBody,
    Unauthorized,
    Forbidden,
    NotFound,
    InvalidState,
    Expired,
    IdempotencyConflict,
    CapabilityMismatch,
    ResourceLimit,
    CryptoFailure,
    PersistenceFailure,
};

enum class RegistrationDecision : uint8_t {
    Approve = 0,
    Reject,
    Expire,
};

struct BleApplicationConnectionState {
    uint64_t registration_grant;
    uint8_t registration_binding[32];
    uint64_t last_request_sequence;
    uint64_t last_response_sequence;
    core::RequestId last_request_id;
    bool renewal_negotiated;
    bool renewal_confirm_pending;
    uint64_t renewal_confirm_deadline_ms;
    uint8_t renewal_nonce[32];

    BleApplicationConnectionState();
    void reset();
};

struct ProductionBleSession {
    bool occupied;
    bool accepted;
    uint8_t record_index;
    core::DeviceId device_id;
    core::FixedBytes<16> registration_id;
    uint32_t credential_generation;
    core::FixedBytes<16> session_handle;
    uint8_t owner_channel_binding[32];
    uint8_t session_nonce[32];
    uint32_t session_id;
    uint8_t phone_address[8];
    uint8_t board_address[8];
    uint8_t address_length;
    uint8_t channel;
    uint8_t preamble_index;
    uint8_t offer_hash[32];
    uint64_t expires_at_ms;
    uint64_t channel_expires_at_ms;
    uint64_t start_generation;
    uint64_t start_deadline_ms;
    ProvisionedStsMaterial psts;
};

// Single authorization predicate shared by the BLE session owner and the UWB
// projection. In particular, epoch 0 is untrusted and must never keep an
// acknowledged (deadline == 0) session eligible for RF ranging.
bool productionRangingSessionAuthorized(
    const PersistentRegistration &registration,
    const ProductionBleSession *session,
    size_t expected_record_index,
    uint64_t now_epoch_ms
);

class BoardBleApplication {
public:
    BoardBleApplication();
    ~BoardBleApplication();

    bool begin(
        PersistentState &state,
        AtomicPersistentStore &atomic_store,
        StateBlobStore &blob_store,
        RangingAuthorizationTerminator &ranging_terminator
    );
    // The LAN bridge installs its composite radio+telemetry barrier once it
    // exists. Before that point the direct radio barrier supplied to begin()
    // remains active.
    void setRangingAuthorizationTerminator(
        RangingAuthorizationTerminator &ranging_terminator
    );
    void reset();

    void setRegistrationAccess(RegistrationAccess &access) { registration_access_ = &access; }
    RegistrationAccess *registrationAccess() { return registration_access_; }
    void setChannelRenewal(BleChannelRenewal &renewal) { channel_renewal_ = &renewal; }
    bool prepareForTlsHandshake();
    void releaseCompletedRenewalTask();

    BleApplicationStatus process(
        BoardBleHandshake &handshake,
        BleApplicationConnectionState &connection,
        const uint8_t *record,
        size_t record_length,
        uint64_t now_epoch_ms,
        uint8_t *response,
        size_t response_capacity,
        size_t &response_length
    );

    // Called by the authenticated LAN owner loop, never from RF or BLE
    // callbacks.  expected_status_generation prevents stale Edge decisions.
    BleApplicationStatus applyRegistrationDecision(
        const core::FixedBytes<16> &registration_id,
        uint64_t expected_status_generation,
        RegistrationDecision decision,
        uint64_t now_epoch_ms
    );
    BleApplicationStatus revokeRegistration(
        const core::FixedBytes<16> &registration_id,
        uint64_t expected_status_generation,
        uint64_t now_epoch_ms
    );
    // Rejected/expired records can be erased and their bounded non-secret
    // request snapshots remain available for exact operation replay. Revoked
    // records retain a privacy-scrubbed tombstone so a deleted authorization
    // cannot be resurrected by replaying an older registration.
    BleApplicationStatus deleteRegistration(
        const core::FixedBytes<16> &registration_id,
        uint64_t expected_status_generation,
        uint64_t now_epoch_ms
    );
    // A fresh physical registration window and a retirement-capable,
    // authenticated Hub with no unresolved receipts are required. Preserve
    // cached terminal operation results; never recycle revoked-only records.
    BleApplicationStatus reclaimDeletedRegistrations(
        const AtomicLanReceiptJournal &receipts,
        bool authenticated_retirement_permitted,
        uint64_t now_epoch_ms,
        size_t &reclaimed
    );
    BleApplicationStatus setPresenceThreshold(
        const core::FixedBytes<16> &registration_id,
        uint64_t expected_status_generation,
        uint32_t threshold_mm,
        uint64_t now_epoch_ms
    );

    void disconnect(const BoardBleHandshake &handshake);
    void expire(uint64_t now_epoch_ms);
    // Consumes the bounded SessionStart deadline once the radio task has
    // installed this exact generation. Repeated acknowledgement is harmless.
    bool acknowledgeSessionStarted(
        size_t record_index,
        uint64_t start_generation,
        uint64_t now_epoch_ms
    );
    const ProductionBleSession *sessionAt(size_t record_index) const;
    const PersistentState *state() const;
    // The same serialized runtime owner processes handshake and application
    // records; no view survives its synchronous call.
    BleHandshakeWorkspace handshakeWorkspace();

private:
    friend class BleChannelRenewal;
    PersistentState *state_;
    AtomicPersistentStore *atomic_store_;
    StateBlobStore *blob_store_;
    RangingAuthorizationTerminator *ranging_terminator_;
    RegistrationAccess *registration_access_;
    BleChannelRenewal *channel_renewal_;
    ProductionBleSession sessions_[kPersistentRegistrationCapacity];
    uint64_t next_start_generation_;
    uint8_t plaintext_[protocol::kMaxBodyBytes];
    uint8_t response_body_[1024];
    // Fixed signed request/offer schemas, not a second general input buffer.
    uint8_t scratch_record_[1024];

    void clearSession(size_t record_index);
    bool commitOrReload();
};

} // namespace production
} // namespace rangelink
