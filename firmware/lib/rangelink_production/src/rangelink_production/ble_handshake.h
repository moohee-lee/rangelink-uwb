#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/secure_channel.h"

namespace rangelink {
namespace production {

constexpr uint64_t kBleSecureChannelLifetimeMs = protocol::kBleChannelLifetimeMs;
// The v2 hello/finish schemas are fixed and do not carry the general 4 KiB
// application body. Bounding handshake workspaces saves scarce internal DRAM
// while the generic secure channel still accepts the contract maximum later.
constexpr size_t kBleHandshakeRecordBytes = 1024;
// server_finish has a fixed bounded schema (well below 512 bytes including
// header and GCM tag); it does not need a full maximum-record allocation.
constexpr size_t kBleServerFinishCacheBytes = 512;
// All board-to-phone v2 response schemas (status, offer, finish, error) fit
// here. Generic channels retain the full protocol record capacity.
constexpr size_t kBleResponseCacheBytes = 1024;

// Borrowed only for one synchronous handshake step. The runtime owner can
// share this temporary workspace with application decoding between steps.
struct BleHandshakeWorkspace {
    uint8_t *plaintext;
    size_t plaintext_capacity;
    uint8_t *scratch;
    size_t scratch_capacity;
};

enum class BleHandshakeState : uint8_t {
    Idle = 0,
    AwaitingClientFinish,
    Established,
    Failed,
};

enum class BleHandshakeStatus : uint8_t {
    Ok = 0,
    ExactDuplicate,
    InvalidArgument,
    InvalidState,
    InvalidRecord,
    InvalidBody,
    UnsupportedVersion,
    CapabilityMismatch,
    BoardIdentityMismatch,
    ClientIdentityInvalid,
    CryptoFailure,
    ResourceLimit,
    Expired,
};

class BoardBleHandshake {
public:
    BoardBleHandshake();
    ~BoardBleHandshake();

    void reset();
    BleHandshakeStatus acceptClientHello(
        const uint8_t *record,
        size_t record_length,
        const PersistentProvisioning &provisioning,
        uint64_t now_epoch_ms,
        uint8_t *server_record,
        size_t server_capacity,
        size_t &server_length,
        const BleHandshakeWorkspace &workspace
    );
    BleHandshakeStatus acceptClientFinish(
        const uint8_t *record,
        size_t record_length,
        uint64_t now_epoch_ms,
        uint8_t *server_record,
        size_t server_capacity,
        size_t &server_length,
        const BleHandshakeWorkspace &workspace
    );

    bool adoptRenewal(const ChannelSecrets &secrets, const uint8_t binding[32],
        uint64_t expires_at_ms, uint64_t now_epoch_ms,
        const core::MessageFingerprint &commit_fingerprint,
        const uint8_t *committed_response, size_t response_length);

    BleHandshakeState state() const;
    bool established(uint64_t now_epoch_ms) const;
    uint64_t expiresAtMs() const;
    BoardSecureChannel &secureChannel();
    const core::DeviceId &clientDeviceId() const;
    const uint8_t *clientIdentityPublicKey() const;
    const core::PublicKeyFingerprint &clientIdentityFingerprint() const;
    const uint8_t *clientCapabilityDigest() const;
    bool permitsRangingSession(uint8_t address_length, uint8_t channel, uint8_t preamble) const;
    const uint8_t *secureChannelBinding() const;

private:
    BleHandshakeState state_;
    uint64_t expires_at_ms_;
    uint32_t last_connection_id_;
    core::RequestId handshake_request_id_;
    core::DeviceId client_device_id_;
    uint8_t client_identity_public_key_[65];
    uint8_t board_identity_private_key_[32];
    core::PublicKeyFingerprint client_identity_fingerprint_;
    uint8_t client_capability_digest_[32];
    uint8_t client_ranging_addresses_ = 0;
    uint8_t client_ranging_channels_ = 0;
    uint8_t client_ranging_preambles_ = 0;
    uint8_t client_nonce_[32];
    uint8_t server_nonce_[32];
    uint8_t hello_transcript_hash_[32];
    uint8_t secure_channel_id_[16];
    uint8_t secure_channel_binding_[32];
    uint8_t ephemeral_private_key_[32];
    uint8_t ephemeral_public_key_[65];
    // Hello records are borrowed only during acceptClientHello. Subsequent
    // messages bind to hello_transcript_hash_, not retained record copies.
    uint8_t cached_server_finish_[kBleServerFinishCacheBytes];
    size_t cached_server_finish_length_;
    uint8_t response_cache_[kBleResponseCacheBytes];
    BoardSecureChannel secure_channel_;

    BleHandshakeStatus fail(BleHandshakeStatus status);
};

} // namespace production
} // namespace rangelink
