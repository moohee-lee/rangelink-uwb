#include "rangelink_production/secure_channel.h"

#include <string.h>

#include "protocol_contract.hpp"
#include "rangelink_production/byte_order.h"
#include "rangelink_production/cbor.h"

namespace rangelink {
namespace production {
namespace {

bool bytesAreZero(const uint8_t *value, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= value[index];
    return aggregate == 0;
}

CryptoStatus prependDomain(
    const char *domain,
    const ByteSpan *parts,
    size_t part_count,
    ByteSpan output[kMaximumCryptoSpans],
    size_t &output_count
) {
    if (domain == nullptr || part_count + 1U > kMaximumCryptoSpans ||
        (parts == nullptr && part_count != 0)) {
        return CryptoStatus::InvalidArgument;
    }
    output[0].data = reinterpret_cast<const uint8_t *>(domain);
    output[0].length = strlen(domain);
    for (size_t index = 0; index < part_count; ++index) output[index + 1U] = parts[index];
    output_count = part_count + 1U;
    return CryptoStatus::Ok;
}

} // namespace

CryptoStatus hashDomainSeparated(
    const char *domain,
    const ByteSpan *parts,
    size_t part_count,
    uint8_t output[32]
) {
    ByteSpan all_parts[kMaximumCryptoSpans] = {};
    size_t all_count = 0;
    const CryptoStatus prepended = prependDomain(
        domain,
        parts,
        part_count,
        all_parts,
        all_count
    );
    return prepended == CryptoStatus::Ok
        ? CryptoProvider::sha256(all_parts, all_count, output)
        : prepended;
}

CryptoStatus signDomainSeparated(
    const uint8_t private_key[32],
    const char *domain,
    const ByteSpan *parts,
    size_t part_count,
    uint8_t signature[64]
) {
    ByteSpan all_parts[kMaximumCryptoSpans] = {};
    size_t all_count = 0;
    const CryptoStatus prepended = prependDomain(
        domain,
        parts,
        part_count,
        all_parts,
        all_count
    );
    return prepended == CryptoStatus::Ok
        ? CryptoProvider::p256SignRawLowS(private_key, all_parts, all_count, signature)
        : prepended;
}

CryptoStatus verifyDomainSeparated(
    const uint8_t public_key[65],
    const char *domain,
    const ByteSpan *parts,
    size_t part_count,
    const uint8_t signature[64]
) {
    ByteSpan all_parts[kMaximumCryptoSpans] = {};
    size_t all_count = 0;
    const CryptoStatus prepended = prependDomain(
        domain,
        parts,
        part_count,
        all_parts,
        all_count
    );
    return prepended == CryptoStatus::Ok
        ? CryptoProvider::p256VerifyRawLowS(
            public_key,
            all_parts,
            all_count,
            signature
        )
        : prepended;
}

CryptoStatus deriveChannelSecrets(
    const HandshakeInputs &inputs,
    ChannelSecrets &output
) {
    memset(&output, 0, sizeof(output));
    if (inputs.connection_id == 0 || bytesAreZero(inputs.ecdh_shared_secret, 32)) {
        return CryptoStatus::InvalidArgument;
    }
    uint8_t connection_id[4] = {};
    writeBe32(connection_id, inputs.connection_id);
    const ByteSpan salt_parts[] = {
        {inputs.client_nonce, sizeof(inputs.client_nonce)},
        {inputs.server_nonce, sizeof(inputs.server_nonce)},
        {connection_id, sizeof(connection_id)},
        {inputs.hello_transcript_hash, sizeof(inputs.hello_transcript_hash)},
    };
    uint8_t salt[32] = {};
    CryptoStatus status = hashDomainSeparated(
        protocol::kHkdfSaltDomain,
        salt_parts,
        sizeof(salt_parts) / sizeof(salt_parts[0]),
        salt
    );
    const ByteSpan client_info[] = {
        {reinterpret_cast<const uint8_t *>(protocol::kHkdfClientToServerWriteKeyLabel),
         sizeof(protocol::kHkdfClientToServerWriteKeyLabel) - 1U},
        {inputs.hello_transcript_hash, sizeof(inputs.hello_transcript_hash)},
    };
    const ByteSpan server_info[] = {
        {reinterpret_cast<const uint8_t *>(protocol::kHkdfServerToClientWriteKeyLabel),
         sizeof(protocol::kHkdfServerToClientWriteKeyLabel) - 1U},
        {inputs.hello_transcript_hash, sizeof(inputs.hello_transcript_hash)},
    };
    const ByteSpan channel_info[] = {
        {reinterpret_cast<const uint8_t *>(protocol::kHkdfSecureChannelIdLabel),
         sizeof(protocol::kHkdfSecureChannelIdLabel) - 1U},
        {inputs.hello_transcript_hash, sizeof(inputs.hello_transcript_hash)},
    };
    if (status == CryptoStatus::Ok) {
        status = CryptoProvider::hkdfSha256(
            salt,
            sizeof(salt),
            inputs.ecdh_shared_secret,
            sizeof(inputs.ecdh_shared_secret),
            client_info,
            sizeof(client_info) / sizeof(client_info[0]),
            output.client_to_server_key,
            sizeof(output.client_to_server_key)
        );
    }
    if (status == CryptoStatus::Ok) {
        status = CryptoProvider::hkdfSha256(
            salt,
            sizeof(salt),
            inputs.ecdh_shared_secret,
            sizeof(inputs.ecdh_shared_secret),
            server_info,
            sizeof(server_info) / sizeof(server_info[0]),
            output.server_to_client_key,
            sizeof(output.server_to_client_key)
        );
    }
    if (status == CryptoStatus::Ok) {
        status = CryptoProvider::hkdfSha256(
            salt,
            sizeof(salt),
            inputs.ecdh_shared_secret,
            sizeof(inputs.ecdh_shared_secret),
            channel_info,
            sizeof(channel_info) / sizeof(channel_info[0]),
            output.secure_channel_id,
            sizeof(output.secure_channel_id)
        );
    }
    if (status == CryptoStatus::Ok &&
        (bytesAreZero(output.client_to_server_key, 32) ||
         bytesAreZero(output.server_to_client_key, 32) ||
         bytesAreZero(output.secure_channel_id, 16) ||
         CryptoProvider::constantTimeEqual(
             output.client_to_server_key,
             output.server_to_client_key,
             32
         ))) {
        status = CryptoStatus::KeyFailure;
    }
    output.connection_id = status == CryptoStatus::Ok ? inputs.connection_id : 0;
    CryptoProvider::secureZero(salt, sizeof(salt));
    if (status != CryptoStatus::Ok) CryptoProvider::secureZero(&output, sizeof(output));
    return status;
}

BoardSecureChannel::BoardSecureChannel(uint8_t *response_cache, size_t response_capacity)
    : ready_(false),
      connection_id_(0),
      transmit_sequence_(1),
      receive_sequence_(0),
      last_encoded_record_(response_cache),
      last_encoded_capacity_(response_cache == nullptr ? 0 : response_capacity),
      last_encoded_length_(0) {
    core::clearFixedBytes(receive_fingerprint_);
    memset(receive_key_, 0, sizeof(receive_key_));
    memset(transmit_key_, 0, sizeof(transmit_key_));
    memset(secure_channel_id_, 0, sizeof(secure_channel_id_));
    if (last_encoded_record_ != nullptr) memset(last_encoded_record_, 0, last_encoded_capacity_);
}

BoardSecureChannel::~BoardSecureChannel() {
    reset();
}

void BoardSecureChannel::reset() {
    CryptoProvider::secureZero(receive_key_, sizeof(receive_key_));
    CryptoProvider::secureZero(transmit_key_, sizeof(transmit_key_));
    CryptoProvider::secureZero(secure_channel_id_, sizeof(secure_channel_id_));
    if (last_encoded_record_ != nullptr) CryptoProvider::secureZero(last_encoded_record_, last_encoded_capacity_);
    ready_ = false;
    connection_id_ = 0;
    transmit_sequence_ = 1;
    last_encoded_length_ = 0;
    receive_sequence_ = 0;
    core::clearFixedBytes(receive_fingerprint_);
}

bool BoardSecureChannel::install(const ChannelSecrets &secrets) {
    reset();
    if (last_encoded_record_ == nullptr || last_encoded_capacity_ <
            protocol::kRecordHeaderBytes + protocol::kAeadTagBytes ||
        secrets.connection_id == 0 ||
        bytesAreZero(secrets.client_to_server_key, 32) ||
        bytesAreZero(secrets.server_to_client_key, 32) ||
        bytesAreZero(secrets.secure_channel_id, 16) ||
        CryptoProvider::constantTimeEqual(
            secrets.client_to_server_key,
            secrets.server_to_client_key,
            32
        )) {
        return false;
    }
    memcpy(receive_key_, secrets.client_to_server_key, 32);
    memcpy(transmit_key_, secrets.server_to_client_key, 32);
    memcpy(secure_channel_id_, secrets.secure_channel_id, 16);
    connection_id_ = secrets.connection_id;
    ready_ = true;
    return true;
}

bool BoardSecureChannel::ready() const { return ready_; }

bool BoardSecureChannel::installRenewed(
    const ChannelSecrets &secrets, const core::MessageFingerprint &commit_fingerprint,
    const uint8_t *committed_response, size_t response_length
) {
    if (committed_response == nullptr || response_length > last_encoded_capacity_ ||
        response_length < protocol::kRecordHeaderBytes + protocol::kAeadTagBytes) return false;
    if (!install(secrets)) return false;
    receive_sequence_ = 1;
    receive_fingerprint_ = commit_fingerprint;
    memcpy(last_encoded_record_, committed_response, response_length);
    last_encoded_length_ = response_length;
    transmit_sequence_ = 2;
    return true;
}

bool BoardSecureChannel::adopt(BoardSecureChannel &candidate) {
    if (&candidate == this || !candidate.ready_ || last_encoded_record_ == nullptr ||
        candidate.last_encoded_length_ > last_encoded_capacity_) return false;
    reset();
    memcpy(receive_key_, candidate.receive_key_, sizeof(receive_key_));
    memcpy(transmit_key_, candidate.transmit_key_, sizeof(transmit_key_));
    memcpy(secure_channel_id_, candidate.secure_channel_id_, sizeof(secure_channel_id_));
    connection_id_ = candidate.connection_id_;
    transmit_sequence_ = candidate.transmit_sequence_;
    receive_sequence_ = candidate.receive_sequence_;
    receive_fingerprint_ = candidate.receive_fingerprint_;
    last_encoded_length_ = candidate.last_encoded_length_;
    memcpy(last_encoded_record_, candidate.last_encoded_record_, last_encoded_length_);
    ready_ = true;
    candidate.reset();
    return true;
}

void BoardSecureChannel::buildNonce(uint64_t sequence, uint8_t nonce[12]) const {
    writeBe32(nonce, connection_id_);
    writeBe64(nonce + 4, sequence);
}

SecureRecordStatus BoardSecureChannel::seal(
    uint16_t message_type,
    uint16_t additional_flags,
    const core::RequestId &request_id,
    const uint8_t *canonical_cbor_body,
    size_t body_length,
    uint8_t *output,
    size_t output_capacity,
    size_t &output_length
) {
    output_length = 0;
    if (!ready_) return SecureRecordStatus::NotReady;
    if ((canonical_cbor_body == nullptr && body_length != 0) || output == nullptr) {
        return SecureRecordStatus::InvalidArgument;
    }
    if (body_length > protocol::kMaxBodyBytes ||
        protocol::kRecordHeaderBytes + body_length + protocol::kAeadTagBytes > last_encoded_capacity_ ||
        output_capacity < protocol::kRecordHeaderBytes + body_length + protocol::kAeadTagBytes) {
        return SecureRecordStatus::ResourceLimit;
    }
    if (validateCanonicalCbor(canonical_cbor_body, body_length) != CborStatus::Ok) {
        return SecureRecordStatus::InvalidBody;
    }
    if ((additional_flags & static_cast<uint16_t>(protocol::RecordFlag::Encrypted)) != 0 ||
        (additional_flags & static_cast<uint16_t>(~(
            static_cast<uint16_t>(protocol::RecordFlag::Response) |
            static_cast<uint16_t>(protocol::RecordFlag::Error)
        ))) != 0 || transmit_sequence_ == UINT64_MAX) {
        return SecureRecordStatus::InvalidRecord;
    }

    RecordHeader header = {};
    header.major = protocol::kV2Major;
    header.minor = protocol::kV2Minor;
    header.message_type = message_type;
    header.flags = static_cast<uint16_t>(
        additional_flags | static_cast<uint16_t>(protocol::RecordFlag::Encrypted)
    );
    header.request_id = request_id;
    header.sequence = transmit_sequence_;
    header.body_length = static_cast<uint32_t>(body_length);
    if (encodeRecordHeader(header, output) != WireStatus::Ok) {
        return SecureRecordStatus::InvalidRecord;
    }
    uint8_t nonce[12] = {};
    buildNonce(header.sequence, nonce);
    uint8_t *const ciphertext = output + protocol::kRecordHeaderBytes;
    uint8_t *const tag = ciphertext + body_length;
    const CryptoStatus encrypted = CryptoProvider::aes256GcmEncrypt(
        transmit_key_,
        nonce,
        output,
        protocol::kRecordHeaderBytes,
        canonical_cbor_body,
        body_length,
        ciphertext,
        tag
    );
    CryptoProvider::secureZero(nonce, sizeof(nonce));
    if (encrypted != CryptoStatus::Ok) {
        CryptoProvider::secureZero(output, protocol::kRecordHeaderBytes + body_length + 16U);
        return SecureRecordStatus::CryptoFailure;
    }
    output_length = protocol::kRecordHeaderBytes + body_length + protocol::kAeadTagBytes;
    memcpy(last_encoded_record_, output, output_length);
    last_encoded_length_ = output_length;
    ++transmit_sequence_;
    return SecureRecordStatus::Ok;
}

SecureRecordStatus BoardSecureChannel::open(
    const uint8_t *record,
    size_t record_length,
    uint8_t *plaintext_buffer,
    size_t plaintext_capacity,
    OpenedRecord &output
) {
    memset(&output, 0, sizeof(output));
    if (!ready_) return SecureRecordStatus::NotReady;
    if (record == nullptr || plaintext_buffer == nullptr) {
        return SecureRecordStatus::InvalidArgument;
    }
    RecordHeader header = {};
    size_t expected_length = 0;
    if (parseRecordHeader(record, record_length, header, expected_length) != WireStatus::Ok ||
        (header.flags & static_cast<uint16_t>(protocol::RecordFlag::Encrypted)) == 0 ||
        header.body_length > plaintext_capacity) {
        return header.body_length > plaintext_capacity
            ? SecureRecordStatus::ResourceLimit
            : SecureRecordStatus::InvalidRecord;
    }
    uint8_t nonce[12] = {};
    buildNonce(header.sequence, nonce);
    const uint8_t *const ciphertext = record + protocol::kRecordHeaderBytes;
    const uint8_t *const tag = ciphertext + header.body_length;
    const CryptoStatus decrypted = CryptoProvider::aes256GcmDecrypt(
        receive_key_,
        nonce,
        record,
        protocol::kRecordHeaderBytes,
        ciphertext,
        header.body_length,
        tag,
        plaintext_buffer
    );
    CryptoProvider::secureZero(nonce, sizeof(nonce));
    if (decrypted != CryptoStatus::Ok) return SecureRecordStatus::CryptoFailure;
    if (validateCanonicalCbor(plaintext_buffer, header.body_length) != CborStatus::Ok) {
        CryptoProvider::secureZero(plaintext_buffer, header.body_length);
        return SecureRecordStatus::InvalidBody;
    }

    uint8_t digest[32] = {};
    const ByteSpan digest_span = {record, record_length};
    if (CryptoProvider::sha256(&digest_span, 1, digest) != CryptoStatus::Ok) {
        CryptoProvider::secureZero(plaintext_buffer, header.body_length);
        return SecureRecordStatus::CryptoFailure;
    }
    core::MessageFingerprint fingerprint = {};
    memcpy(fingerprint.bytes, digest, sizeof(fingerprint.bytes));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (header.sequence != 0 && receive_sequence_ != UINT64_MAX &&
        header.sequence == receive_sequence_ + 1U) {
        receive_sequence_ = header.sequence;
        receive_fingerprint_ = fingerprint;
        output.header = header;
        output.body = plaintext_buffer;
        output.body_length = header.body_length;
        return SecureRecordStatus::Ok;
    }
    CryptoProvider::secureZero(plaintext_buffer, header.body_length);
    if (header.sequence != 0 && header.sequence == receive_sequence_) {
        return core::fixedBytesEqual(receive_fingerprint_, fingerprint)
            ? SecureRecordStatus::ExactDuplicate : SecureRecordStatus::SequenceConflict;
    }
    return SecureRecordStatus::OutOfOrder;
}

const uint8_t *BoardSecureChannel::lastEncodedRecord() const {
    return last_encoded_length_ == 0 ? nullptr : last_encoded_record_;
}

size_t BoardSecureChannel::lastEncodedRecordLength() const { return last_encoded_length_; }
uint64_t BoardSecureChannel::nextTransmitSequence() const { return transmit_sequence_; }
uint64_t BoardSecureChannel::highestReceiveSequence() const {
    return receive_sequence_;
}

} // namespace production
} // namespace rangelink
