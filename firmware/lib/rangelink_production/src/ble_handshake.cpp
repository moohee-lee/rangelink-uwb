#include "rangelink_production/ble_handshake.h"

#include <string.h>

#include "protocol_contract.hpp"
#include "rangelink_core/fixed_types.h"
#include "rangelink_production/byte_order.h"
#include "rangelink_production/ble_capabilities.h"
#include "rangelink_production/cbor.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/wire.h"

namespace rangelink {
namespace production {
namespace {

using protocol::MessageType;
using protocol::RecordFlag;

bool rangesOverlap(const void *left, size_t left_length,
                   const void *right, size_t right_length) {
    const uintptr_t a = reinterpret_cast<uintptr_t>(left);
    const uintptr_t b = reinterpret_cast<uintptr_t>(right);
    return a >= b ? a - b < right_length : b - a < left_length;
}

bool workspaceValid(const BleHandshakeWorkspace &workspace,
                    const uint8_t *record, size_t record_length,
                    uint8_t *output, size_t output_capacity,
                    const BoardBleHandshake *owner) {
    if (workspace.plaintext == nullptr || workspace.scratch == nullptr ||
        workspace.plaintext_capacity < kBleHandshakeRecordBytes ||
        workspace.scratch_capacity < kBleHandshakeRecordBytes ||
        rangesOverlap(record, record_length, output, output_capacity) ||
        rangesOverlap(workspace.plaintext, kBleHandshakeRecordBytes,
                      workspace.scratch, kBleHandshakeRecordBytes)) return false;
    const uint8_t *buffers[] = {workspace.plaintext, workspace.scratch};
    for (const uint8_t *buffer : buffers) {
        if (rangesOverlap(buffer, kBleHandshakeRecordBytes, record, record_length) ||
            rangesOverlap(buffer, kBleHandshakeRecordBytes, output, output_capacity) ||
            rangesOverlap(buffer, kBleHandshakeRecordBytes, owner, sizeof(*owner))) return false;
    }
    return true;
}

class ScopedHandshakeWorkspace final {
public:
    explicit ScopedHandshakeWorkspace(const BleHandshakeWorkspace &workspace)
        : workspace_(workspace) { wipe(); }
    ~ScopedHandshakeWorkspace() { wipe(); }
private:
    const BleHandshakeWorkspace &workspace_;
    void wipe() {
        CryptoProvider::secureZero(workspace_.plaintext, kBleHandshakeRecordBytes);
        CryptoProvider::secureZero(workspace_.scratch, kBleHandshakeRecordBytes);
    }
};

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate == 0;
}

bool readFixedBytes(CborReader &reader, uint8_t *output, size_t expected_length) {
    const uint8_t *value = nullptr;
    size_t length = 0;
    if (reader.readBytes(value, length) != CborStatus::Ok || length != expected_length) {
        return false;
    }
    memcpy(output, value, length);
    return true;
}

bool readExpectedKey(CborReader &reader, uint64_t expected) {
    uint64_t key = 0;
    return reader.readUnsigned(key) == CborStatus::Ok && key == expected;
}

bool parseSupportedVersions(CborReader &reader) {
    size_t count = 0;
    if (reader.readArrayHeader(count) != CborStatus::Ok || count == 0 || count > 4) return false;
    bool supports_v2 = false;
    for (size_t index = 0; index < count; ++index) {
        size_t pair_count = 0;
        uint64_t major = 0;
        uint64_t minor = 0;
        if (reader.readArrayHeader(pair_count) != CborStatus::Ok || pair_count != 2 ||
            reader.readUnsigned(major) != CborStatus::Ok ||
            reader.readUnsigned(minor) != CborStatus::Ok ||
            major > UINT8_MAX || minor > UINT8_MAX) return false;
        if (major == protocol::kV2Major && minor == protocol::kV2Minor) supports_v2 = true;
    }
    return supports_v2;
}

struct CapabilityArray {
    size_t count;
    bool has_2;
    bool has_4;
    bool has_5;
    bool has_8;
    bool has_9;
    uint8_t ranging_preambles;
};

enum class CapabilityArrayKind : uint8_t {
    AddressLength = 0,
    ConfigId,
    Channel,
    Preamble,
    SlotDuration,
};

bool readCapabilityArray(
    CborReader &reader,
    size_t maximum_count,
    CapabilityArrayKind kind,
    CapabilityArray &output
) {
    output = {};
    size_t count = 0;
    if (reader.readArrayHeader(count) != CborStatus::Ok || count > maximum_count) return false;
    uint8_t seen[32] = {};
    for (size_t index = 0; index < count; ++index) {
        uint64_t value = 0;
        if (reader.readUnsigned(value) != CborStatus::Ok || value > UINT8_MAX) return false;
        const uint8_t byte_value = static_cast<uint8_t>(value);
        const uint8_t bit = static_cast<uint8_t>(1U << (byte_value & 7U));
        uint8_t &seen_byte = seen[byte_value >> 3U];
        if ((seen_byte & bit) != 0) return false;
        seen_byte = static_cast<uint8_t>(seen_byte | bit);
        if (kind == CapabilityArrayKind::AddressLength && value != 2 && value != 8) {
            return false;
        }
        if (kind == CapabilityArrayKind::Preamble && value == 0) return false;
        if (kind == CapabilityArrayKind::SlotDuration && value != 1 && value != 2) {
            return false;
        }
        output.has_2 = output.has_2 || value == 2;
        output.has_4 = output.has_4 || value == 4;
        output.has_5 = output.has_5 || value == 5;
        output.has_8 = output.has_8 || value == 8;
        output.has_9 = output.has_9 || value == 9;
        if (value >= 9 && value <= 12) {
            output.ranging_preambles |= static_cast<uint8_t>(1U << (value - 9));
        }
    }
    output.count = count;
    return true;
}

bool validateClientCapabilities(const uint8_t *input, size_t length,
                               uint8_t &address_mask, uint8_t &channel_mask,
                               uint8_t &preamble_mask) {
    address_mask = channel_mask = preamble_mask = 0;
    CborReader reader(input, length);
    size_t count = 0;
    if (reader.readMapHeader(count) != CborStatus::Ok || count != 8) return false;
    bool uwb = false;
    bool psts = false;
    CapabilityArray addresses = {};
    CapabilityArray configs = {};
    CapabilityArray channels = {};
    CapabilityArray preambles = {};
    CapabilityArray slots = {};
    if (!readExpectedKey(reader, 0) || reader.readBoolean(uwb) != CborStatus::Ok ||
        !readExpectedKey(reader, 1) || reader.readBoolean(psts) != CborStatus::Ok ||
        !readExpectedKey(reader, 2) ||
        !readCapabilityArray(reader, 2, CapabilityArrayKind::AddressLength, addresses) ||
        !readExpectedKey(reader, 3) ||
        !readCapabilityArray(reader, 8, CapabilityArrayKind::ConfigId, configs) ||
        !readExpectedKey(reader, 4) ||
        !readCapabilityArray(reader, 16, CapabilityArrayKind::Channel, channels) ||
        !readExpectedKey(reader, 5) ||
        !readCapabilityArray(reader, 32, CapabilityArrayKind::Preamble, preambles) ||
        !readExpectedKey(reader, 6) ||
        !readCapabilityArray(reader, 2, CapabilityArrayKind::SlotDuration, slots) ||
        !readExpectedKey(reader, 7)) return false;
    bool background = false;
    if (reader.readBoolean(background) != CborStatus::Ok || !reader.finished()) return false;

    // Unsupported phones still need an authenticated BLE channel so that onboarding and
    // registration status remain available. They must not claim any UWB-only capability.
    if (!uwb) {
        return !psts && !background && addresses.count == 0 && configs.count == 0 &&
            channels.count == 0 && preambles.count == 0 && slots.count == 0;
    }
    if (psts) {
        // AndroidX may select a preamble only after opening a controller scope, so an empty
        // preamble set is valid here. The actual preamble is authenticated in session_request.
        if (addresses.count == 0 || !(addresses.has_2 || addresses.has_8) ||
            !configs.has_4 || !(channels.has_5 || channels.has_9) || !slots.has_2) return false;
        address_mask = (addresses.has_2 ? 1U : 0U) | (addresses.has_8 ? 2U : 0U);
        channel_mask = (channels.has_5 ? 1U : 0U) | (channels.has_9 ? 2U : 0U);
        preamble_mask = preambles.count == 0 ? 15U : preambles.ranging_preambles;
        return true;
    }
    return true;
}

struct ClientHelloData {
    uint8_t client_nonce[32];
    core::DeviceId device_id;
    uint8_t identity_public_key[65];
    uint8_t ephemeral_public_key[65];
    uint8_t expected_board_fingerprint[32];
    uint8_t capability_digest[32];
    uint8_t ranging_addresses;
    uint8_t ranging_channels;
    uint8_t ranging_preambles;
};

bool parseClientHelloBody(const uint8_t *body, size_t length, ClientHelloData &output) {
    memset(&output, 0, sizeof(output));
    if (validateCanonicalCbor(body, length) != CborStatus::Ok) return false;
    CborReader reader(body, length);
    size_t fields = 0;
    if (reader.readMapHeader(fields) != CborStatus::Ok || fields != 7 ||
        !readExpectedKey(reader, 0) || !parseSupportedVersions(reader) ||
        !readExpectedKey(reader, 1) || !readFixedBytes(reader, output.client_nonce, 32) ||
        !readExpectedKey(reader, 2) || !readFixedBytes(reader, output.device_id.bytes, 16) ||
        !readExpectedKey(reader, 3) || !readFixedBytes(reader, output.identity_public_key, 65) ||
        !readExpectedKey(reader, 4) || !readFixedBytes(reader, output.ephemeral_public_key, 65) ||
        !readExpectedKey(reader, 5)) return false;
    const size_t capability_start = reader.position();
    if (reader.skip() != CborStatus::Ok) return false;
    const size_t capability_length = reader.position() - capability_start;
    if (!validateClientCapabilities(body + capability_start, capability_length,
            output.ranging_addresses, output.ranging_channels, output.ranging_preambles) ||
        !readExpectedKey(reader, 6) ||
        !readFixedBytes(reader, output.expected_board_fingerprint, 32) ||
        !reader.finished()) return false;
    const ByteSpan capability = {body + capability_start, capability_length};
    if (hashDomainSeparated(protocol::kCapabilityDigestDomain, &capability, 1,
                            output.capability_digest) != CryptoStatus::Ok) return false;
    return !bytesAreZero(output.client_nonce, 32) &&
        !core::fixedBytesAreZero(output.device_id) &&
        output.identity_public_key[0] == 0x04U && output.ephemeral_public_key[0] == 0x04U;
}

void writeBoardCapabilities(CborWriter &writer) {
    writer.writeMapHeader(8);
    writer.writeUnsigned(0); writer.writeBoolean(true);
    writer.writeUnsigned(1); writer.writeBoolean(true);
    writer.writeUnsigned(2); writer.writeArrayHeader(2);
    writer.writeUnsigned(2); writer.writeUnsigned(8);
    writer.writeUnsigned(3); writer.writeArrayHeader(1); writer.writeUnsigned(4);
    writer.writeUnsigned(4); writer.writeArrayHeader(2);
    writer.writeUnsigned(5); writer.writeUnsigned(9);
    writer.writeUnsigned(5); writer.writeArrayHeader(2);
    writer.writeUnsigned(9); writer.writeUnsigned(10);
    writer.writeUnsigned(6); writer.writeArrayHeader(1); writer.writeUnsigned(2);
    writer.writeUnsigned(7); writer.writeBoolean(false);
}

bool buildServerHelloBody(
    uint8_t *output,
    size_t capacity,
    size_t &length,
    const PersistentProvisioning &provisioning,
    const uint8_t server_nonce[32],
    const uint8_t ephemeral_public_key[65],
    uint32_t connection_id,
    const uint8_t client_hello_hash[32],
    const uint8_t *signature
) {
    CborWriter writer(output, capacity);
    writer.writeMapHeader(signature == nullptr ? 9 : 10);
    writer.writeUnsigned(0); writer.writeArrayHeader(2);
    writer.writeUnsigned(protocol::kV2Major); writer.writeUnsigned(protocol::kV2Minor);
    writer.writeUnsigned(1); writer.writeBytes(server_nonce, 32);
    writer.writeUnsigned(2); writer.writeBytes(provisioning.board_id.bytes, 16);
    writer.writeUnsigned(3); writer.writeBytes(provisioning.board_identity_public_key, 65);
    writer.writeUnsigned(4); writer.writeBytes(provisioning.board_identity_fingerprint, 32);
    writer.writeUnsigned(5); writer.writeBytes(ephemeral_public_key, 65);
    writer.writeUnsigned(6); writeBoardCapabilities(writer);
    uint8_t encoded_connection_id[4] = {};
    writeBe32(encoded_connection_id, connection_id);
    writer.writeUnsigned(7); writer.writeBytes(encoded_connection_id, 4);
    writer.writeUnsigned(8); writer.writeBytes(client_hello_hash, 32);
    if (signature != nullptr) {
        writer.writeUnsigned(9); writer.writeBytes(signature, 64);
    }
    length = writer.size();
    return writer.ok();
}

bool buildRecord(
    const RecordHeader &template_header,
    const uint8_t *body,
    size_t body_length,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    if (body_length > protocol::kMaxBodyBytes ||
        capacity < protocol::kRecordHeaderBytes + body_length) return false;
    RecordHeader header = template_header;
    header.body_length = static_cast<uint32_t>(body_length);
    if (encodeRecordHeader(header, output) != WireStatus::Ok) return false;
    memcpy(output + protocol::kRecordHeaderBytes, body, body_length);
    length = protocol::kRecordHeaderBytes + body_length;
    return true;
}

struct ClientFinishData {
    uint8_t transcript_hash[32];
    uint8_t identity_signature[64];
    uint8_t client_fingerprint[32];
};

bool parseClientFinishBody(const uint8_t *body, size_t length, ClientFinishData &output) {
    memset(&output, 0, sizeof(output));
    CborReader reader(body, length);
    size_t fields = 0;
    return validateCanonicalCbor(body, length) == CborStatus::Ok &&
        reader.readMapHeader(fields) == CborStatus::Ok && fields == 3 &&
        readExpectedKey(reader, 0) && readFixedBytes(reader, output.transcript_hash, 32) &&
        readExpectedKey(reader, 1) && readFixedBytes(reader, output.identity_signature, 64) &&
        readExpectedKey(reader, 2) && readFixedBytes(reader, output.client_fingerprint, 32) &&
        reader.finished();
}

bool buildClientFinishTbs(const ClientFinishData &finish, uint8_t *body, size_t &length) {
    CborWriter writer(body, 256);
    writer.writeMapHeader(2);
    writer.writeUnsigned(0); writer.writeBytes(finish.transcript_hash, 32);
    writer.writeUnsigned(2); writer.writeBytes(finish.client_fingerprint, 32);
    length = writer.size();
    return writer.ok();
}

bool buildServerFinishBody(
    uint8_t *body,
    size_t capacity,
    size_t &length,
    const uint8_t transcript_hash[32],
    const uint8_t secure_channel_id[16],
    uint64_t expires_at_ms,
    const uint8_t *signature
) {
    CborWriter writer(body, capacity);
    writer.writeMapHeader(signature == nullptr ? 3 : 4);
    writer.writeUnsigned(0); writer.writeBytes(transcript_hash, 32);
    if (signature != nullptr) {
        writer.writeUnsigned(1); writer.writeBytes(signature, 64);
    }
    writer.writeUnsigned(2); writer.writeBytes(secure_channel_id, 16);
    writer.writeUnsigned(3); writer.writeUnsigned(expires_at_ms);
    length = writer.size();
    return writer.ok();
}

} // namespace

BoardBleHandshake::BoardBleHandshake()
    : state_(BleHandshakeState::Idle),
      expires_at_ms_(0),
      last_connection_id_(0),
      cached_server_finish_length_(0),
      secure_channel_(response_cache_, sizeof(response_cache_)) {
    memset(client_identity_public_key_, 0, sizeof(client_identity_public_key_));
    memset(board_identity_private_key_, 0, sizeof(board_identity_private_key_));
    memset(client_capability_digest_, 0, sizeof(client_capability_digest_));
    memset(client_nonce_, 0, sizeof(client_nonce_));
    memset(server_nonce_, 0, sizeof(server_nonce_));
    memset(hello_transcript_hash_, 0, sizeof(hello_transcript_hash_));
    memset(secure_channel_id_, 0, sizeof(secure_channel_id_));
    memset(secure_channel_binding_, 0, sizeof(secure_channel_binding_));
    memset(ephemeral_private_key_, 0, sizeof(ephemeral_private_key_));
    memset(ephemeral_public_key_, 0, sizeof(ephemeral_public_key_));
    memset(cached_server_finish_, 0, sizeof(cached_server_finish_));
    memset(&handshake_request_id_, 0, sizeof(handshake_request_id_));
    memset(&client_device_id_, 0, sizeof(client_device_id_));
    memset(&client_identity_fingerprint_, 0, sizeof(client_identity_fingerprint_));
}

BoardBleHandshake::~BoardBleHandshake() { reset(); }

void BoardBleHandshake::reset() {
    const uint32_t previous_connection_id = last_connection_id_;
    CryptoProvider::secureZero(client_identity_public_key_, sizeof(client_identity_public_key_));
    CryptoProvider::secureZero(board_identity_private_key_,
                               sizeof(board_identity_private_key_));
    CryptoProvider::secureZero(client_capability_digest_, sizeof(client_capability_digest_));
    client_ranging_addresses_ = client_ranging_channels_ = client_ranging_preambles_ = 0;
    CryptoProvider::secureZero(client_nonce_, sizeof(client_nonce_));
    CryptoProvider::secureZero(server_nonce_, sizeof(server_nonce_));
    CryptoProvider::secureZero(hello_transcript_hash_, sizeof(hello_transcript_hash_));
    CryptoProvider::secureZero(secure_channel_id_, sizeof(secure_channel_id_));
    CryptoProvider::secureZero(secure_channel_binding_, sizeof(secure_channel_binding_));
    CryptoProvider::secureZero(ephemeral_private_key_, sizeof(ephemeral_private_key_));
    CryptoProvider::secureZero(ephemeral_public_key_, sizeof(ephemeral_public_key_));
    CryptoProvider::secureZero(cached_server_finish_, sizeof(cached_server_finish_));
    core::clearFixedBytes(client_device_id_);
    core::clearFixedBytes(handshake_request_id_);
    core::clearFixedBytes(client_identity_fingerprint_);
    secure_channel_.reset();
    state_ = BleHandshakeState::Idle;
    expires_at_ms_ = 0;
    last_connection_id_ = previous_connection_id;
    cached_server_finish_length_ = 0;
}

BleHandshakeStatus BoardBleHandshake::fail(BleHandshakeStatus status) {
    reset();
    state_ = BleHandshakeState::Failed;
    return status;
}

BleHandshakeStatus BoardBleHandshake::acceptClientHello(
    const uint8_t *record,
    size_t record_length,
    const PersistentProvisioning &provisioning,
    uint64_t now_epoch_ms,
    uint8_t *server_record,
    size_t server_capacity,
    size_t &server_length,
    const BleHandshakeWorkspace &workspace
) {
    server_length = 0;
    if (record == nullptr || server_record == nullptr) return BleHandshakeStatus::InvalidArgument;
    if (record_length > kBleHandshakeRecordBytes) {
        return BleHandshakeStatus::ResourceLimit;
    }
    if (!workspaceValid(workspace, record, record_length, server_record,
                        server_capacity, this)) return BleHandshakeStatus::InvalidArgument;
    ScopedHandshakeWorkspace workspace_wipe(workspace);
    uint8_t *const plaintext_ = workspace.plaintext;
    uint8_t *const scratch_record_ = workspace.scratch;
    if (now_epoch_ms == 0) return BleHandshakeStatus::Expired;
    if (state_ != BleHandshakeState::Idle && state_ != BleHandshakeState::Failed) {
        return BleHandshakeStatus::InvalidState;
    }
    reset();
    if (!provisioning.board_identity_provisioned ||
        provisioning.board_identity_public_key[0] != 0x04U) {
        return fail(BleHandshakeStatus::BoardIdentityMismatch);
    }
    RecordHeader client_header = {};
    size_t expected_length = 0;
    if (parseRecordHeader(record, record_length, client_header, expected_length) != WireStatus::Ok ||
        client_header.message_type != static_cast<uint16_t>(MessageType::ClientHello) ||
        client_header.flags != 0 || client_header.sequence != 0 ||
        core::fixedBytesAreZero(client_header.request_id)) {
        return fail(BleHandshakeStatus::InvalidRecord);
    }
    ClientHelloData hello = {};
    if (!parseClientHelloBody(record + protocol::kRecordHeaderBytes,
                              client_header.body_length, hello)) {
        return fail(BleHandshakeStatus::InvalidBody);
    }
    if (!CryptoProvider::constantTimeEqual(hello.expected_board_fingerprint,
                                           provisioning.board_identity_fingerprint, 32)) {
        return fail(BleHandshakeStatus::BoardIdentityMismatch);
    }
    uint8_t board_fingerprint[32] = {};
    const ByteSpan board_key = {provisioning.board_identity_public_key, 65};
    if (CryptoProvider::sha256(&board_key, 1, board_fingerprint) != CryptoStatus::Ok ||
        !CryptoProvider::constantTimeEqual(board_fingerprint,
                                           provisioning.board_identity_fingerprint, 32)) {
        CryptoProvider::secureZero(board_fingerprint, sizeof(board_fingerprint));
        return fail(BleHandshakeStatus::BoardIdentityMismatch);
    }
    CryptoProvider::secureZero(board_fingerprint, sizeof(board_fingerprint));
    handshake_request_id_ = client_header.request_id;
    client_device_id_ = hello.device_id;
    memcpy(client_identity_public_key_, hello.identity_public_key, 65);
    memcpy(board_identity_private_key_, provisioning.board_identity_private_key,
           sizeof(board_identity_private_key_));
    memcpy(client_capability_digest_, hello.capability_digest, 32);
    client_ranging_addresses_ = hello.ranging_addresses;
    client_ranging_channels_ = hello.ranging_channels;
    client_ranging_preambles_ = hello.ranging_preambles;
    memcpy(client_nonce_, hello.client_nonce, 32);
    const ByteSpan client_wire = {record, record_length};
    uint8_t client_hello_hash[32] = {};
    if (hashDomainSeparated(protocol::kClientHelloHashDomain, &client_wire, 1,
                            client_hello_hash) != CryptoStatus::Ok ||
        CryptoProvider::generateP256KeyPair(ephemeral_private_key_,
                                            ephemeral_public_key_) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    if (CryptoProvider::randomBytes(server_nonce_, sizeof(server_nonce_)) != CryptoStatus::Ok ||
        bytesAreZero(server_nonce_, sizeof(server_nonce_))) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    uint8_t connection_bytes[4] = {};
    uint32_t connection_id = 0;
    for (uint8_t attempt = 0; attempt < 4 &&
         (connection_id == 0 || connection_id == last_connection_id_); ++attempt) {
        if (CryptoProvider::randomBytes(connection_bytes, sizeof(connection_bytes)) !=
            CryptoStatus::Ok) return fail(BleHandshakeStatus::CryptoFailure);
        connection_id = readBe32(connection_bytes);
    }
    CryptoProvider::secureZero(connection_bytes, sizeof(connection_bytes));
    if (connection_id == 0 || connection_id == last_connection_id_) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }

    size_t tbs_body_length = 0;
    if (!buildServerHelloBody(plaintext_, kBleHandshakeRecordBytes, tbs_body_length,
                              provisioning, server_nonce_, ephemeral_public_key_,
                              connection_id, client_hello_hash, nullptr)) {
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    RecordHeader server_header = {};
    server_header.major = protocol::kV2Major;
    server_header.minor = protocol::kV2Minor;
    server_header.message_type = static_cast<uint16_t>(MessageType::ServerHello);
    server_header.flags = static_cast<uint16_t>(RecordFlag::Response);
    server_header.request_id = client_header.request_id;
    server_header.sequence = 0;
    size_t tbs_record_length = 0;
    if (!buildRecord(server_header, plaintext_, tbs_body_length, scratch_record_,
                     kBleHandshakeRecordBytes, tbs_record_length)) {
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    const ByteSpan signature_parts[] = {
        {record, record_length},
        {scratch_record_, tbs_record_length},
    };
    uint8_t signature[64] = {};
    if (signDomainSeparated(provisioning.board_identity_private_key,
                            protocol::kServerHelloSignatureDomain,
                            signature_parts, 2, signature) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    size_t final_body_length = 0;
    if (!buildServerHelloBody(plaintext_, kBleHandshakeRecordBytes, final_body_length,
                              provisioning, server_nonce_, ephemeral_public_key_,
                              connection_id, client_hello_hash, signature) ||
        !buildRecord(server_header, plaintext_, final_body_length, server_record,
                     server_capacity, server_length)) {
        CryptoProvider::secureZero(signature, sizeof(signature));
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    CryptoProvider::secureZero(signature, sizeof(signature));
    const ByteSpan hello_parts[] = {
        {record, record_length},
        {server_record, server_length},
    };
    if (hashDomainSeparated(protocol::kHelloTranscriptHashDomain, hello_parts, 2,
                            hello_transcript_hash_) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    uint8_t shared_secret[32] = {};
    if (CryptoProvider::p256Ecdh(ephemeral_private_key_, hello.ephemeral_public_key,
                                shared_secret) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::ClientIdentityInvalid);
    }
    HandshakeInputs inputs = {};
    memcpy(inputs.client_nonce, client_nonce_, 32);
    memcpy(inputs.server_nonce, server_nonce_, 32);
    inputs.connection_id = connection_id;
    memcpy(inputs.hello_transcript_hash, hello_transcript_hash_, 32);
    memcpy(inputs.ecdh_shared_secret, shared_secret, 32);
    ChannelSecrets secrets = {};
    const CryptoStatus derived = deriveChannelSecrets(inputs, secrets);
    CryptoProvider::secureZero(shared_secret, sizeof(shared_secret));
    CryptoProvider::secureZero(&inputs, sizeof(inputs));
    if (derived != CryptoStatus::Ok || !secure_channel_.install(secrets)) {
        CryptoProvider::secureZero(&secrets, sizeof(secrets));
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    memcpy(secure_channel_id_, secrets.secure_channel_id, 16);
    CryptoProvider::secureZero(&secrets, sizeof(secrets));
    CryptoProvider::secureZero(ephemeral_private_key_, sizeof(ephemeral_private_key_));
    const ByteSpan client_identity = {client_identity_public_key_, 65};
    if (CryptoProvider::sha256(&client_identity, 1,
                               client_identity_fingerprint_.bytes) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    last_connection_id_ = connection_id;
    expires_at_ms_ =
        core::saturatingAddMilliseconds(now_epoch_ms, kBleSecureChannelLifetimeMs);
    state_ = BleHandshakeState::AwaitingClientFinish;
    return BleHandshakeStatus::Ok;
}

BleHandshakeStatus BoardBleHandshake::acceptClientFinish(
    const uint8_t *record,
    size_t record_length,
    uint64_t now_epoch_ms,
    uint8_t *server_record,
    size_t server_capacity,
    size_t &server_length,
    const BleHandshakeWorkspace &workspace
) {
    server_length = 0;
    if (record == nullptr || server_record == nullptr) return BleHandshakeStatus::InvalidArgument;
    if (record_length > kBleHandshakeRecordBytes) return BleHandshakeStatus::ResourceLimit;
    if (!workspaceValid(workspace, record, record_length, server_record,
                        server_capacity, this)) return BleHandshakeStatus::InvalidArgument;
    ScopedHandshakeWorkspace workspace_wipe(workspace);
    uint8_t *const plaintext_ = workspace.plaintext;
    uint8_t *const scratch_record_ = workspace.scratch;
    if (now_epoch_ms == 0 || now_epoch_ms > expires_at_ms_) {
        return fail(BleHandshakeStatus::Expired);
    }
    OpenedRecord opened = {};
    const SecureRecordStatus opened_status = secure_channel_.open(
        record, record_length, plaintext_, kBleHandshakeRecordBytes, opened
    );
    if (opened_status == SecureRecordStatus::ExactDuplicate &&
        state_ == BleHandshakeState::Established && cached_server_finish_length_ != 0) {
        if (server_capacity < cached_server_finish_length_) return BleHandshakeStatus::ResourceLimit;
        memcpy(server_record, cached_server_finish_, cached_server_finish_length_);
        server_length = cached_server_finish_length_;
        return BleHandshakeStatus::ExactDuplicate;
    }
    if (state_ != BleHandshakeState::AwaitingClientFinish) return BleHandshakeStatus::InvalidState;
    if (opened_status != SecureRecordStatus::Ok ||
        opened.header.message_type != static_cast<uint16_t>(MessageType::ClientFinish) ||
        (opened.header.flags & static_cast<uint16_t>(RecordFlag::Response)) != 0 ||
        opened.header.sequence != 1 ||
        !core::fixedBytesEqual(opened.header.request_id, handshake_request_id_)) {
        return fail(BleHandshakeStatus::InvalidRecord);
    }

    ClientFinishData finish = {};
    if (!parseClientFinishBody(opened.body, opened.body_length, finish) ||
        !CryptoProvider::constantTimeEqual(finish.transcript_hash,
                                           hello_transcript_hash_, 32) ||
        !CryptoProvider::constantTimeEqual(finish.client_fingerprint,
                                           client_identity_fingerprint_.bytes, 32)) {
        return fail(BleHandshakeStatus::ClientIdentityInvalid);
    }
    size_t tbs_body_length = 0;
    if (!buildClientFinishTbs(finish, scratch_record_ + protocol::kRecordHeaderBytes,
                              tbs_body_length)) {
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    RecordHeader client_tbs_header = opened.header;
    client_tbs_header.body_length = static_cast<uint32_t>(tbs_body_length);
    if (encodeRecordHeader(client_tbs_header, scratch_record_) != WireStatus::Ok) {
        return fail(BleHandshakeStatus::InvalidRecord);
    }
    const size_t tbs_record_length = protocol::kRecordHeaderBytes + tbs_body_length;
    const ByteSpan client_signature_parts[] = {
        {hello_transcript_hash_, 32},
        {secure_channel_id_, 16},
        {scratch_record_, tbs_record_length},
    };
    if (verifyDomainSeparated(client_identity_public_key_,
                              protocol::kClientFinishSignatureDomain,
                              client_signature_parts, 3,
                              finish.identity_signature) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::ClientIdentityInvalid);
    }

    RecordHeader client_plain_header = opened.header;
    client_plain_header.body_length = static_cast<uint32_t>(opened.body_length);
    if (encodeRecordHeader(client_plain_header, scratch_record_) != WireStatus::Ok ||
        protocol::kRecordHeaderBytes + opened.body_length > kBleHandshakeRecordBytes) {
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    memcpy(scratch_record_ + protocol::kRecordHeaderBytes, opened.body, opened.body_length);
    const size_t client_plain_length = protocol::kRecordHeaderBytes + opened.body_length;
    const ByteSpan client_finish_hash_parts[] = {
        {hello_transcript_hash_, sizeof(hello_transcript_hash_)},
        {scratch_record_, client_plain_length},
    };
    uint8_t client_finish_hash[32] = {};
    if (hashDomainSeparated(protocol::kClientFinishTranscriptHashDomain,
                            client_finish_hash_parts,
                            sizeof(client_finish_hash_parts) /
                                sizeof(client_finish_hash_parts[0]),
                            client_finish_hash) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }

    size_t server_tbs_body_length = 0;
    if (!buildServerFinishBody(plaintext_, kBleHandshakeRecordBytes, server_tbs_body_length,
                               client_finish_hash, secure_channel_id_, expires_at_ms_, nullptr)) {
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    RecordHeader server_tbs_header = {};
    server_tbs_header.major = protocol::kV2Major;
    server_tbs_header.minor = protocol::kV2Minor;
    server_tbs_header.message_type = static_cast<uint16_t>(MessageType::ServerFinish);
    server_tbs_header.flags = static_cast<uint16_t>(RecordFlag::Encrypted) |
        static_cast<uint16_t>(RecordFlag::Response);
    server_tbs_header.request_id = opened.header.request_id;
    server_tbs_header.sequence = secure_channel_.nextTransmitSequence();
    uint8_t server_plain_header_bytes[protocol::kRecordHeaderBytes] = {};
    server_tbs_header.body_length = static_cast<uint32_t>(server_tbs_body_length);
    if (encodeRecordHeader(server_tbs_header, server_plain_header_bytes) != WireStatus::Ok) {
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    const ByteSpan server_signature_parts[] = {
        {client_finish_hash, sizeof(client_finish_hash)},
        {server_plain_header_bytes, sizeof(server_plain_header_bytes)},
        {plaintext_, server_tbs_body_length},
    };
    uint8_t server_signature[64] = {};
    if (bytesAreZero(board_identity_private_key_, 32) ||
        signDomainSeparated(board_identity_private_key_,
                            protocol::kServerFinishSignatureDomain,
                            server_signature_parts, 3,
                            server_signature) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    size_t server_body_length = 0;
    if (!buildServerFinishBody(plaintext_, kBleHandshakeRecordBytes, server_body_length,
                               client_finish_hash, secure_channel_id_, expires_at_ms_,
                               server_signature)) {
        CryptoProvider::secureZero(server_signature, sizeof(server_signature));
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    CryptoProvider::secureZero(server_signature, sizeof(server_signature));
    RecordHeader server_plain_header = server_tbs_header;
    server_plain_header.body_length = static_cast<uint32_t>(server_body_length);
    if (encodeRecordHeader(server_plain_header, server_plain_header_bytes) != WireStatus::Ok) {
        return fail(BleHandshakeStatus::ResourceLimit);
    }
    const ByteSpan binding_parts[] = {
        {hello_transcript_hash_, 32},
        {scratch_record_, client_plain_length},
        {server_plain_header_bytes, sizeof(server_plain_header_bytes)},
        {plaintext_, server_body_length},
    };
    if (hashDomainSeparated(protocol::kSecureChannelBindingDomain, binding_parts, 4,
                            secure_channel_binding_) != CryptoStatus::Ok) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    const SecureRecordStatus sealed = secure_channel_.seal(
        static_cast<uint16_t>(MessageType::ServerFinish),
        static_cast<uint16_t>(RecordFlag::Response),
        opened.header.request_id,
        plaintext_, server_body_length,
        server_record, server_capacity, server_length
    );
    if (sealed != SecureRecordStatus::Ok || server_length > sizeof(cached_server_finish_)) {
        return fail(BleHandshakeStatus::CryptoFailure);
    }
    memcpy(cached_server_finish_, server_record, server_length);
    cached_server_finish_length_ = server_length;
    state_ = BleHandshakeState::Established;
    CryptoProvider::secureZero(board_identity_private_key_,
                               sizeof(board_identity_private_key_));
    CryptoProvider::secureZero(client_finish_hash, sizeof(client_finish_hash));
    return BleHandshakeStatus::Ok;
}

BleHandshakeState BoardBleHandshake::state() const { return state_; }
bool BoardBleHandshake::adoptRenewal(
    const ChannelSecrets &secrets, const uint8_t binding[32],
    uint64_t expires_at_ms, uint64_t now_epoch_ms,
    const core::MessageFingerprint &commit_fingerprint,
    const uint8_t *committed_response, size_t response_length
) {
    if (!established(now_epoch_ms) || expires_at_ms <= expires_at_ms_ ||
        expires_at_ms <= now_epoch_ms || bytesAreZero(binding, 32) ||
        !secure_channel_.installRenewed(secrets, commit_fingerprint, committed_response, response_length)) return false;
    expires_at_ms_ = expires_at_ms;
    last_connection_id_ = secrets.connection_id;
    memcpy(secure_channel_id_, secrets.secure_channel_id, 16);
    memcpy(secure_channel_binding_, binding, 32);
    core::clearFixedBytes(handshake_request_id_);
    CryptoProvider::secureZero(client_nonce_, sizeof(client_nonce_));
    CryptoProvider::secureZero(server_nonce_, sizeof(server_nonce_));
    CryptoProvider::secureZero(hello_transcript_hash_, sizeof(hello_transcript_hash_));
    CryptoProvider::secureZero(cached_server_finish_, sizeof(cached_server_finish_));
    cached_server_finish_length_ = 0;
    CryptoProvider::secureZero(board_identity_private_key_, sizeof(board_identity_private_key_));
    CryptoProvider::secureZero(ephemeral_private_key_, sizeof(ephemeral_private_key_));
    CryptoProvider::secureZero(ephemeral_public_key_, sizeof(ephemeral_public_key_));
    return true;
}
bool BoardBleHandshake::established(uint64_t now_epoch_ms) const {
    return now_epoch_ms != 0 && state_ == BleHandshakeState::Established &&
        now_epoch_ms <= expires_at_ms_;
}
uint64_t BoardBleHandshake::expiresAtMs() const { return expires_at_ms_; }
BoardSecureChannel &BoardBleHandshake::secureChannel() { return secure_channel_; }
const core::DeviceId &BoardBleHandshake::clientDeviceId() const { return client_device_id_; }
const uint8_t *BoardBleHandshake::clientIdentityPublicKey() const {
    return client_identity_public_key_;
}
const core::PublicKeyFingerprint &BoardBleHandshake::clientIdentityFingerprint() const {
    return client_identity_fingerprint_;
}
const uint8_t *BoardBleHandshake::clientCapabilityDigest() const {
    return client_capability_digest_;
}

bool BoardBleHandshake::permitsRangingSession(uint8_t address_length,
                                              uint8_t channel, uint8_t preamble) const {
    const uint8_t address_bit = address_length == 2 ? 1U : address_length == 8 ? 2U : 0U;
    const uint8_t channel_bit = channel == 5 ? 1U : channel == 9 ? 2U : 0U;
    return state_ == BleHandshakeState::Established &&
        (client_ranging_addresses_ & address_bit) != 0 &&
        (client_ranging_channels_ & channel_bit) != 0 &&
        preamble >= 9 && preamble <= 12 &&
        (client_ranging_preambles_ & (1U << (preamble - 9))) != 0;
}
const uint8_t *BoardBleHandshake::secureChannelBinding() const {
    return secure_channel_binding_;
}

bool validateProductionClientCapabilities(const uint8_t *input, size_t length) {
    if ((input == nullptr && length != 0) ||
        validateCanonicalCbor(input, length) != CborStatus::Ok) return false;
    uint8_t addresses = 0, channels = 0, preambles = 0;
    return validateClientCapabilities(input, length, addresses, channels, preambles);
}

bool encodeProductionBoardCapabilities(
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    output_length = 0;
    if (output == nullptr) return false;
    CborWriter writer(output, capacity);
    writeBoardCapabilities(writer);
    if (!writer.ok()) return false;
    output_length = writer.size();
    return true;
}

} // namespace production
} // namespace rangelink
