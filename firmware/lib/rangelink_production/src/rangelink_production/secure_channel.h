#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/replay_window.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/wire.h"

namespace rangelink {
namespace production {

struct HandshakeInputs {
    uint8_t client_nonce[32];
    uint8_t server_nonce[32];
    uint32_t connection_id;
    uint8_t hello_transcript_hash[32];
    uint8_t ecdh_shared_secret[32];
};

struct ChannelSecrets {
    uint8_t client_to_server_key[32];
    uint8_t server_to_client_key[32];
    uint8_t secure_channel_id[16];
    uint32_t connection_id;
};

CryptoStatus deriveChannelSecrets(
    const HandshakeInputs &inputs,
    ChannelSecrets &output
);

CryptoStatus hashDomainSeparated(
    const char *domain,
    const ByteSpan *parts,
    size_t part_count,
    uint8_t output[32]
);

CryptoStatus signDomainSeparated(
    const uint8_t private_key[32],
    const char *domain,
    const ByteSpan *parts,
    size_t part_count,
    uint8_t signature[64]
);

CryptoStatus verifyDomainSeparated(
    const uint8_t public_key[65],
    const char *domain,
    const ByteSpan *parts,
    size_t part_count,
    const uint8_t signature[64]
);

enum class SecureRecordStatus : uint8_t {
    Ok = 0,
    ExactDuplicate,
    NotReady,
    InvalidArgument,
    InvalidRecord,
    SequenceConflict,
    OutOfOrder,
    CryptoFailure,
    InvalidBody,
    ResourceLimit,
};

struct OpenedRecord {
    RecordHeader header;
    const uint8_t *body;
    size_t body_length;
};

class BoardSecureChannel {
public:
    // The caller owns this replay-response cache for the channel lifetime.
    BoardSecureChannel(uint8_t *response_cache, size_t response_capacity);
    ~BoardSecureChannel();
    BoardSecureChannel(const BoardSecureChannel &) = delete;
    BoardSecureChannel &operator=(const BoardSecureChannel &) = delete;

    bool install(const ChannelSecrets &secrets);
    // Transfers an independently authenticated channel, including its exact
    // replay/response state, without reusing the previous traffic keys.
    bool adopt(BoardSecureChannel &candidate);
    bool installRenewed(const ChannelSecrets &secrets,
        const core::MessageFingerprint &commit_fingerprint,
        const uint8_t *committed_response, size_t response_length);
    void reset();
    bool ready() const;

    SecureRecordStatus seal(
        uint16_t message_type,
        uint16_t additional_flags,
        const core::RequestId &request_id,
        const uint8_t *canonical_cbor_body,
        size_t body_length,
        uint8_t *output,
        size_t output_capacity,
        size_t &output_length
    );
    SecureRecordStatus open(
        const uint8_t *record,
        size_t record_length,
        uint8_t *plaintext_buffer,
        size_t plaintext_capacity,
        OpenedRecord &output
    );

    const uint8_t *lastEncodedRecord() const;
    size_t lastEncodedRecordLength() const;
    uint64_t nextTransmitSequence() const;
    uint64_t highestReceiveSequence() const;

private:
    bool ready_;
    uint8_t receive_key_[32];
    uint8_t transmit_key_[32];
    uint8_t secure_channel_id_[16];
    uint32_t connection_id_;
    uint64_t transmit_sequence_;
    // BLE permits only a byte-identical retry of the most recent request,
    // before the peer advances. Older requests are rejected by the application
    // dispatcher; they do not need the LAN protocol's 64-entry replay ring.
    uint64_t receive_sequence_;
    core::MessageFingerprint receive_fingerprint_;
    uint8_t *last_encoded_record_;
    size_t last_encoded_capacity_;
    size_t last_encoded_length_;

    void buildNonce(uint64_t sequence, uint8_t nonce[12]) const;
};

} // namespace production
} // namespace rangelink
