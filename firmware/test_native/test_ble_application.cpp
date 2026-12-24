#include "test_support.h"
#include "registration_access_fixture.h"

#include <string.h>

#include "protocol_contract.hpp"
#include "rangelink_production/ble_application.h"
#include "rangelink_production/ble_channel_renewal.h"
#include "rangelink_production/byte_order.h"
#include "rangelink_production/cbor.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/lan_control.h"
#include "rangelink_production/lan_receipt_journal.h"
#include "rangelink_production/secure_channel.h"
#include "rangelink_production/wire.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

class MemoryBlobStore final : public StateBlobStore {
public:
    MemoryBlobStore() : fail_reads(false), fail_writes(false) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readSlot(uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        length = 0;
        if (fail_reads || slot > 1 || lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeSlot(uint8_t slot, const uint8_t *input, size_t length) override {
        if (fail_writes || slot > 1 || length > sizeof(images[slot])) return false;
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kPersistentImageMaximumBytes];
    size_t lengths[2];
    bool fail_reads;
    bool fail_writes;
};

class RecordingRangingTerminator final
    : public RangingAuthorizationTerminator {
public:
    RecordingRangingTerminator()
        : application(nullptr), allow(true), calls(0),
          last_record_index(UINT8_MAX), observed_session_cleared(true) {}

    bool stopAndZeroizeRecord(uint8_t record_index) override {
        ++calls;
        last_record_index = record_index;
        if (application != nullptr) {
            observed_session_cleared = observed_session_cleared &&
                application->sessionAt(record_index) == nullptr;
        }
        return allow;
    }

    BoardBleApplication *application;
    bool allow;
    size_t calls;
    uint8_t last_record_index;
    bool observed_session_cleared;
};

class RetirementReceiptStore final : public LanReceiptJournalBlobStore {
public:
    uint8_t images[2][kLanReceiptJournalEncodedBytes] = {};
    size_t lengths[2] = {};
    LanReceiptStorageStatus readLanReceiptSlot(uint8_t slot, uint8_t *output,
        size_t capacity, size_t &length) override {
        length = 0;
        if (slot > 1 || capacity < lengths[slot]) return LanReceiptStorageStatus::IoFailure;
        if (lengths[slot] == 0) return LanReceiptStorageStatus::NotFound;
        length = lengths[slot]; memcpy(output, images[slot], length);
        return LanReceiptStorageStatus::Ok;
    }
    LanReceiptStorageStatus writeLanReceiptSlot(uint8_t slot, const uint8_t *input,
        size_t length) override {
        if (slot > 1 || length != sizeof(images[slot])) return LanReceiptStorageStatus::IoFailure;
        memcpy(images[slot], input, length); lengths[slot] = length;
        return LanReceiptStorageStatus::Ok;
    }
};

bool initializeRetirementReceipts(RetirementReceiptStore &store,
    AtomicLanReceiptJournal &journal, uint64_t epoch) {
    RL_CHECK_EQ(journal.initialize(store, epoch), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.markBaselineCompatibilityEstablished(store), LanReceiptJournalStatus::Ok);
    LanUpgradeTransitionDescriptor transition = {};
    transition.valid = true;
    transition.transition_id = fixedValue<RequestId>(93);
    memset(transition.transition_hash, 0x43, 32);
    transition.controller_epoch = transition.board_epoch = transition.receipt_epoch = epoch;
    transition.controller_generation = transition.credential_generation = transition.key_id = 1;
    transition.target_minor = 1;
    RL_CHECK_EQ(journal.prepareTarget(store, transition), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(journal.activateTarget(store, transition), LanReceiptJournalStatus::Ok);
    return true;
}

bool recordWithBody(
    RecordHeader header,
    const uint8_t *body,
    size_t body_length,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (capacity < rangelink::protocol::kRecordHeaderBytes + body_length) return false;
    header.body_length = static_cast<uint32_t>(body_length);
    if (encodeRecordHeader(header, output) != WireStatus::Ok) return false;
    memcpy(output + rangelink::protocol::kRecordHeaderBytes, body, body_length);
    length = rangelink::protocol::kRecordHeaderBytes + body_length;
    return true;
}

bool readBytesExact(CborReader &reader, uint8_t *output, size_t expected) {
    const uint8_t *bytes = nullptr;
    size_t length = 0;
    if (reader.readBytes(bytes, length) != CborStatus::Ok || length != expected) return false;
    memcpy(output, bytes, length);
    return true;
}

bool readExpectedKey(CborReader &reader, uint64_t expected) {
    uint64_t key = 0;
    return reader.readUnsigned(key) == CborStatus::Ok && key == expected;
}

void writeClientCapabilities(CborWriter &writer, bool uwb = true) {
    writer.writeMapHeader(8);
    writer.writeUnsigned(0); writer.writeBoolean(uwb);
    writer.writeUnsigned(1); writer.writeBoolean(uwb);
    if (!uwb) {
        for (uint8_t key = 2; key <= 6; ++key) {
            writer.writeUnsigned(key); writer.writeArrayHeader(0);
        }
        writer.writeUnsigned(7); writer.writeBoolean(false);
        return;
    }
    writer.writeUnsigned(2); writer.writeArrayHeader(2);
    writer.writeUnsigned(2); writer.writeUnsigned(8);
    writer.writeUnsigned(3); writer.writeArrayHeader(1); writer.writeUnsigned(4);
    writer.writeUnsigned(4); writer.writeArrayHeader(2);
    writer.writeUnsigned(5); writer.writeUnsigned(9);
    writer.writeUnsigned(5); writer.writeArrayHeader(0);
    writer.writeUnsigned(6); writer.writeArrayHeader(1); writer.writeUnsigned(2);
    writer.writeUnsigned(7); writer.writeBoolean(true);
}

bool initializeBoardIdentity(PersistentProvisioning &provisioning) {
    provisioning.board_identity_provisioned = true;
    provisioning.board_id = fixedValue<FixedBytes<16>>(5);
    if (CryptoProvider::generateP256KeyPair(
            provisioning.board_identity_private_key,
            provisioning.board_identity_public_key) != CryptoStatus::Ok) return false;
    const ByteSpan public_key = {provisioning.board_identity_public_key, 65};
    return CryptoProvider::sha256(
        &public_key, 1, provisioning.board_identity_fingerprint
    ) == CryptoStatus::Ok;
}

class SecureClientFixture {
public:
    SecureClientFixture()
        : capabilities_length(0), established_at_ms(0) {
        memset(client_identity_private, 0, sizeof(client_identity_private));
        memset(client_identity_public, 0, sizeof(client_identity_public));
        memset(client_ephemeral_private, 0, sizeof(client_ephemeral_private));
        memset(client_ephemeral_public, 0, sizeof(client_ephemeral_public));
        memset(client_fingerprint, 0, sizeof(client_fingerprint));
        memset(capabilities, 0, sizeof(capabilities));
        memset(capability_digest, 0, sizeof(capability_digest));
    }

    ~SecureClientFixture() {
        CryptoProvider::secureZero(client_identity_private,
                                   sizeof(client_identity_private));
        CryptoProvider::secureZero(client_ephemeral_private,
                                   sizeof(client_ephemeral_private));
        CryptoProvider::secureZero(&secrets, sizeof(secrets));
    }

    using HandshakeExchange = bool (*)(void *, bool, const uint8_t *, size_t, uint8_t *, size_t, size_t &);
    bool establish(const PersistentProvisioning &provisioning, uint64_t now_ms,
                   const SecureClientFixture *identity_source = nullptr,
                   const uint8_t *nonce_override = nullptr,
                   HandshakeExchange exchange = nullptr, void *exchange_context = nullptr,
                   bool uwb = true) {
        established_at_ms = now_ms;
        device_id = identity_source != nullptr ? identity_source->device_id : fixedValue<DeviceId>(31);
        if (identity_source != nullptr) {
            memcpy(client_identity_private, identity_source->client_identity_private, 32);
            memcpy(client_identity_public, identity_source->client_identity_public, 65);
        } else {
            RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(
                            client_identity_private, client_identity_public), CryptoStatus::Ok);
        }
        RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(
                        client_ephemeral_private, client_ephemeral_public), CryptoStatus::Ok);

        CborWriter capability_writer(capabilities, sizeof(capabilities));
        writeClientCapabilities(capability_writer, uwb);
        RL_CHECK(capability_writer.ok());
        capabilities_length = capability_writer.size();
        const ByteSpan capability_span = {capabilities, capabilities_length};
        RL_CHECK_EQ(hashDomainSeparated(rangelink::protocol::kCapabilityDigestDomain,
                                       &capability_span, 1, capability_digest),
                    CryptoStatus::Ok);

        uint8_t client_nonce[32] = {};
        for (size_t index = 0; index < sizeof(client_nonce); ++index) {
            client_nonce[index] = static_cast<uint8_t>(index + 1U);
        }
        if (nonce_override != nullptr) memcpy(client_nonce, nonce_override, 32);
        uint8_t hello_body[1024] = {};
        CborWriter hello_writer(hello_body, sizeof(hello_body));
        hello_writer.writeMapHeader(7);
        hello_writer.writeUnsigned(0); hello_writer.writeArrayHeader(1);
        hello_writer.writeArrayHeader(2);
        hello_writer.writeUnsigned(rangelink::protocol::kV2Major);
        hello_writer.writeUnsigned(rangelink::protocol::kV2Minor);
        hello_writer.writeUnsigned(1); hello_writer.writeBytes(client_nonce, 32);
        hello_writer.writeUnsigned(2); hello_writer.writeBytes(device_id.bytes, 16);
        hello_writer.writeUnsigned(3); hello_writer.writeBytes(client_identity_public, 65);
        hello_writer.writeUnsigned(4); hello_writer.writeBytes(client_ephemeral_public, 65);
        hello_writer.writeUnsigned(5);
        hello_writer.writeCanonicalValue(capabilities, capabilities_length);
        hello_writer.writeUnsigned(6);
        hello_writer.writeBytes(provisioning.board_identity_fingerprint, 32);
        RL_CHECK(hello_writer.ok());

        const RequestId hello_request_id = fixedValue<RequestId>(71);
        RecordHeader hello_header = {};
        hello_header.major = rangelink::protocol::kV2Major;
        hello_header.minor = rangelink::protocol::kV2Minor;
        hello_header.message_type = static_cast<uint16_t>(
            rangelink::protocol::MessageType::ClientHello);
        hello_header.request_id = hello_request_id;
        uint8_t client_hello[2048] = {};
        size_t client_hello_length = 0;
        RL_CHECK(recordWithBody(hello_header, hello_body, hello_writer.size(),
                                client_hello, sizeof(client_hello), client_hello_length));

        uint8_t server_hello[4096] = {};
        size_t server_hello_length = 0;
        if (exchange != nullptr) {
            RL_CHECK(exchange(exchange_context, true, client_hello, client_hello_length,
                server_hello, sizeof(server_hello), server_hello_length));
        } else RL_CHECK_EQ(board.acceptClientHello(
                        client_hello, client_hello_length, provisioning, now_ms,
                        server_hello, sizeof(server_hello), server_hello_length, workspace),
                    BleHandshakeStatus::Ok);

        RecordHeader server_header = {};
        size_t expected_length = 0;
        RL_CHECK_EQ(parseRecordHeader(server_hello, server_hello_length,
                                      server_header, expected_length), WireStatus::Ok);
        CborReader server_reader(
            server_hello + rangelink::protocol::kRecordHeaderBytes,
            server_header.body_length);
        size_t fields = 0;
        size_t version_fields = 0;
        uint64_t ignored = 0;
        uint8_t server_nonce[32] = {};
        uint8_t server_ephemeral_public[65] = {};
        uint8_t connection_bytes[4] = {};
        RL_CHECK_EQ(server_reader.readMapHeader(fields), CborStatus::Ok);
        RL_CHECK_EQ(fields, 10U);
        RL_CHECK(readExpectedKey(server_reader, 0));
        RL_CHECK_EQ(server_reader.readArrayHeader(version_fields), CborStatus::Ok);
        RL_CHECK_EQ(version_fields, 2U);
        RL_CHECK_EQ(server_reader.readUnsigned(ignored), CborStatus::Ok);
        RL_CHECK_EQ(server_reader.readUnsigned(ignored), CborStatus::Ok);
        RL_CHECK(readExpectedKey(server_reader, 1));
        RL_CHECK(readBytesExact(server_reader, server_nonce, 32));
        for (uint64_t key = 2; key <= 4; ++key) {
            RL_CHECK(readExpectedKey(server_reader, key));
            RL_CHECK_EQ(server_reader.skip(), CborStatus::Ok);
        }
        RL_CHECK(readExpectedKey(server_reader, 5));
        RL_CHECK(readBytesExact(server_reader, server_ephemeral_public, 65));
        RL_CHECK(readExpectedKey(server_reader, 6));
        RL_CHECK_EQ(server_reader.skip(), CborStatus::Ok);
        RL_CHECK(readExpectedKey(server_reader, 7));
        RL_CHECK(readBytesExact(server_reader, connection_bytes, 4));
        RL_CHECK(readExpectedKey(server_reader, 8));
        RL_CHECK_EQ(server_reader.skip(), CborStatus::Ok);
        RL_CHECK(readExpectedKey(server_reader, 9));
        RL_CHECK_EQ(server_reader.skip(), CborStatus::Ok);
        RL_CHECK(server_reader.finished());

        uint8_t hello_hash[32] = {};
        const ByteSpan hello_parts[] = {
            {client_hello, client_hello_length},
            {server_hello, server_hello_length},
        };
        RL_CHECK_EQ(hashDomainSeparated(
                        rangelink::protocol::kHelloTranscriptHashDomain,
                        hello_parts, 2, hello_hash), CryptoStatus::Ok);
        uint8_t shared_secret[32] = {};
        RL_CHECK_EQ(CryptoProvider::p256Ecdh(
                        client_ephemeral_private, server_ephemeral_public, shared_secret),
                    CryptoStatus::Ok);
        HandshakeInputs inputs = {};
        memcpy(inputs.client_nonce, client_nonce, 32);
        memcpy(inputs.server_nonce, server_nonce, 32);
        inputs.connection_id = readBe32(connection_bytes);
        memcpy(inputs.hello_transcript_hash, hello_hash, 32);
        memcpy(inputs.ecdh_shared_secret, shared_secret, 32);
        RL_CHECK_EQ(deriveChannelSecrets(inputs, secrets), CryptoStatus::Ok);

        const ByteSpan client_public = {client_identity_public, 65};
        RL_CHECK_EQ(CryptoProvider::sha256(
                        &client_public, 1, client_fingerprint), CryptoStatus::Ok);
        uint8_t finish_tbs_body[256] = {};
        CborWriter finish_tbs_writer(finish_tbs_body, sizeof(finish_tbs_body));
        finish_tbs_writer.writeMapHeader(2);
        finish_tbs_writer.writeUnsigned(0); finish_tbs_writer.writeBytes(hello_hash, 32);
        finish_tbs_writer.writeUnsigned(2);
        finish_tbs_writer.writeBytes(client_fingerprint, 32);
        RL_CHECK(finish_tbs_writer.ok());
        RecordHeader finish_header = {};
        finish_header.major = rangelink::protocol::kV2Major;
        finish_header.minor = rangelink::protocol::kV2Minor;
        finish_header.message_type = static_cast<uint16_t>(
            rangelink::protocol::MessageType::ClientFinish);
        finish_header.flags = static_cast<uint16_t>(
            rangelink::protocol::RecordFlag::Encrypted);
        finish_header.request_id = hello_request_id;
        finish_header.sequence = 1;
        uint8_t finish_tbs_record[512] = {};
        size_t finish_tbs_length = 0;
        RL_CHECK(recordWithBody(finish_header, finish_tbs_body,
                                finish_tbs_writer.size(), finish_tbs_record,
                                sizeof(finish_tbs_record), finish_tbs_length));
        const ByteSpan finish_signature_parts[] = {
            {hello_hash, 32},
            {secrets.secure_channel_id, 16},
            {finish_tbs_record, finish_tbs_length},
        };
        uint8_t finish_signature[64] = {};
        RL_CHECK_EQ(signDomainSeparated(
                        client_identity_private,
                        rangelink::protocol::kClientFinishSignatureDomain,
                        finish_signature_parts, 3, finish_signature), CryptoStatus::Ok);

        ChannelSecrets client_secrets = {};
        memcpy(client_secrets.client_to_server_key,
               secrets.server_to_client_key, 32);
        memcpy(client_secrets.server_to_client_key,
               secrets.client_to_server_key, 32);
        memcpy(client_secrets.secure_channel_id, secrets.secure_channel_id, 16);
        client_secrets.connection_id = secrets.connection_id;
        RL_CHECK(client_channel.install(client_secrets));

        uint8_t finish_body[256] = {};
        CborWriter finish_writer(finish_body, sizeof(finish_body));
        finish_writer.writeMapHeader(3);
        finish_writer.writeUnsigned(0); finish_writer.writeBytes(hello_hash, 32);
        finish_writer.writeUnsigned(1); finish_writer.writeBytes(finish_signature, 64);
        finish_writer.writeUnsigned(2); finish_writer.writeBytes(client_fingerprint, 32);
        RL_CHECK(finish_writer.ok());
        uint8_t client_finish[512] = {};
        size_t client_finish_length = 0;
        RL_CHECK_EQ(client_channel.seal(
                        static_cast<uint16_t>(rangelink::protocol::MessageType::ClientFinish),
                        0, hello_request_id, finish_body, finish_writer.size(),
                        client_finish, sizeof(client_finish), client_finish_length),
                    SecureRecordStatus::Ok);
        uint8_t server_finish[1024] = {};
        size_t server_finish_length = 0;
        if (exchange != nullptr) {
            RL_CHECK(exchange(exchange_context, false, client_finish, client_finish_length,
                server_finish, sizeof(server_finish), server_finish_length));
        } else RL_CHECK_EQ(board.acceptClientFinish(
                        client_finish, client_finish_length, now_ms + 1U,
                        server_finish, sizeof(server_finish), server_finish_length, workspace),
                    BleHandshakeStatus::Ok);
        uint8_t server_finish_plain[512] = {};
        OpenedRecord opened_finish = {};
        RL_CHECK_EQ(client_channel.open(
                        server_finish, server_finish_length, server_finish_plain,
                        sizeof(server_finish_plain), opened_finish), SecureRecordStatus::Ok);
        RL_CHECK_EQ(opened_finish.header.message_type,
                    static_cast<uint16_t>(rangelink::protocol::MessageType::ServerFinish));
        if (exchange == nullptr) RL_CHECK(board.established(now_ms + 1U));
        uint8_t client_plain[512] = {}, server_plain[512] = {};
        size_t client_plain_length = 0, server_plain_length = 0;
        RecordHeader client_finish_header = {};
        RL_CHECK_EQ(parseRecordHeader(client_finish, client_finish_length, client_finish_header, expected_length), WireStatus::Ok);
        RL_CHECK(recordWithBody(client_finish_header, finish_body, finish_writer.size(),
            client_plain, sizeof(client_plain), client_plain_length));
        RL_CHECK(recordWithBody(opened_finish.header, opened_finish.body, opened_finish.body_length,
            server_plain, sizeof(server_plain), server_plain_length));
        const ByteSpan binding_parts[] = {{hello_hash, 32}, {client_plain, client_plain_length},
            {server_plain, server_plain_length}};
        RL_CHECK_EQ(hashDomainSeparated(rangelink::protocol::kSecureChannelBindingDomain,
            binding_parts, 3, channel_binding), CryptoStatus::Ok);
        if (exchange == nullptr) RL_CHECK(memcmp(channel_binding, board.secureChannelBinding(), 32) == 0);
        CryptoProvider::secureZero(&client_secrets, sizeof(client_secrets));
        CryptoProvider::secureZero(shared_secret, sizeof(shared_secret));
        return true;
    }

    uint8_t handshake_plaintext[kBleHandshakeRecordBytes] = {};
    uint8_t handshake_scratch[kBleHandshakeRecordBytes] = {};
    const BleHandshakeWorkspace workspace{handshake_plaintext, sizeof(handshake_plaintext), handshake_scratch, sizeof(handshake_scratch)};
    BoardBleHandshake board;
    uint8_t client_response_cache[rangelink::protocol::kMaxRecordBytes] = {};
    BoardSecureChannel client_channel{client_response_cache, sizeof(client_response_cache)};
    ChannelSecrets secrets = {};
    DeviceId device_id = {};
    uint8_t client_identity_private[32];
    uint8_t client_identity_public[65];
    uint8_t client_ephemeral_private[32];
    uint8_t client_ephemeral_public[65];
    uint8_t client_fingerprint[32];
    uint8_t capabilities[256];
    size_t capabilities_length;
    uint8_t capability_digest[32];
    uint8_t channel_binding[32] = {};
    uint64_t established_at_ms;
};

void writeRegistrationLogicalBody(
    CborWriter &writer,
    const SecureClientFixture &client,
    const Alias &alias,
    const uint8_t registration_nonce[32],
    uint64_t requested_at_ms,
    const RequestId &operation_id,
    const uint8_t *signature
) {
    writer.writeMapHeader(signature == nullptr ? 9 : 10);
    writer.writeUnsigned(0); writer.writeBytes(client.device_id.bytes, 16);
    writer.writeUnsigned(1); writer.writeBytes(client.client_fingerprint, 32);
    writer.writeUnsigned(2);
    writer.writeText(reinterpret_cast<const char *>(alias.bytes), alias.byte_length);
    writer.writeUnsigned(3); writer.writeArrayHeader(2);
    writer.writeUnsigned(rangelink::protocol::kV2Major);
    writer.writeUnsigned(rangelink::protocol::kV2Minor);
    writer.writeUnsigned(4);
    writer.writeCanonicalValue(client.capabilities, client.capabilities_length);
    writer.writeUnsigned(5); writer.writeBytes(client.capability_digest, 32);
    writer.writeUnsigned(6); writer.writeBytes(registration_nonce, 32);
    if (signature != nullptr) {
        writer.writeUnsigned(7); writer.writeBytes(signature, 64);
    }
    writer.writeUnsigned(8); writer.writeUnsigned(requested_at_ms);
    writer.writeUnsigned(9); writer.writeBytes(operation_id.bytes, 16);
}

bool sealRegistrationRequest(
    SecureClientFixture &client,
    const RequestId &request_id,
    const RequestId &operation_id,
    uint64_t requested_at_ms,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    const Alias alias = validAlias("Galaxy test phone");
    uint8_t registration_nonce[32] = {};
    for (size_t index = 0; index < sizeof(registration_nonce); ++index) {
        registration_nonce[index] = static_cast<uint8_t>(0x80U + index);
    }
    uint8_t logical_body[1024] = {};
    CborWriter logical_writer(logical_body, sizeof(logical_body));
    writeRegistrationLogicalBody(logical_writer, client, alias, registration_nonce,
                                 requested_at_ms, operation_id, nullptr);
    if (!logical_writer.ok()) return false;
    RecordHeader proof_header = {};
    proof_header.major = rangelink::protocol::kV2Major;
    proof_header.minor = rangelink::protocol::kV2Minor;
    proof_header.message_type = static_cast<uint16_t>(
        rangelink::protocol::MessageType::RegisterRequest);
    proof_header.flags = static_cast<uint16_t>(
        rangelink::protocol::RecordFlag::Encrypted);
    proof_header.request_id = request_id;
    proof_header.sequence = client.client_channel.nextTransmitSequence();
    uint8_t proof_record[1200] = {};
    size_t proof_length = 0;
    if (!recordWithBody(proof_header, logical_body, logical_writer.size(),
                        proof_record, sizeof(proof_record), proof_length)) return false;
    const ByteSpan proof_parts[] = {
        {client.board.secureChannelBinding(), 32},
        {proof_record, proof_length},
    };
    uint8_t signature[64] = {};
    if (signDomainSeparated(
            client.client_identity_private,
            rangelink::protocol::kRegisterProofOfPossessionSignatureDomain,
            proof_parts, 2, signature) != CryptoStatus::Ok) return false;
    uint8_t body[1200] = {};
    CborWriter writer(body, sizeof(body));
    writeRegistrationLogicalBody(writer, client, alias, registration_nonce,
                                 requested_at_ms, operation_id, signature);
    if (!writer.ok()) return false;
    const SecureRecordStatus sealed = client.client_channel.seal(
        static_cast<uint16_t>(rangelink::protocol::MessageType::RegisterRequest),
        0, request_id, body, writer.size(), output, capacity, length);
    CryptoProvider::secureZero(signature, sizeof(signature));
    return sealed == SecureRecordStatus::Ok;
}

struct StatusBody {
    FixedBytes<16> registration_id;
    PersistentRegistrationState state;
    uint64_t status_generation;
    uint32_t credential_generation;
    RequestId operation_id;
};

bool parseStatusBody(const OpenedRecord &opened, StatusBody &status) {
    memset(&status, 0, sizeof(status));
    CborReader reader(opened.body, opened.body_length);
    size_t fields = 0;
    uint64_t value = 0;
    uint8_t ignored_device[16] = {};
    if (reader.readMapHeader(fields) != CborStatus::Ok || fields != 10 ||
        !readExpectedKey(reader, 0) || !readBytesExact(reader, ignored_device, 16) ||
        !readExpectedKey(reader, 1) ||
        !readBytesExact(reader, status.registration_id.bytes, 16) ||
        !readExpectedKey(reader, 2) || reader.readUnsigned(value) != CborStatus::Ok) return false;
    status.state = static_cast<PersistentRegistrationState>(value);
    if (!readExpectedKey(reader, 3) || reader.readUnsigned(status.status_generation) !=
            CborStatus::Ok ||
        !readExpectedKey(reader, 4) || reader.readUnsigned(value) != CborStatus::Ok ||
        value > UINT32_MAX) return false;
    status.credential_generation = static_cast<uint32_t>(value);
    for (uint64_t key = 5; key <= 8; ++key) {
        if (!readExpectedKey(reader, key) || reader.skip() != CborStatus::Ok) return false;
    }
    return readExpectedKey(reader, 9) &&
        readBytesExact(reader, status.operation_id.bytes, 16) && reader.finished();
}

bool openApplicationResponse(
    SecureClientFixture &client,
    const uint8_t *wire,
    size_t wire_length,
    uint8_t *plaintext,
    size_t plaintext_capacity,
    OpenedRecord &opened
) {
    return client.client_channel.open(
        wire, wire_length, plaintext, plaintext_capacity, opened
    ) == SecureRecordStatus::Ok;
}

bool sealStatusQuery(
    SecureClientFixture &client,
    const RequestId &request_id,
    const RequestId &operation_id,
    uint64_t known_generation,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    uint8_t body[128] = {};
    CborWriter writer(body, sizeof(body));
    writer.writeMapHeader(3);
    writer.writeUnsigned(0); writer.writeBytes(client.device_id.bytes, 16);
    writer.writeUnsigned(1); writer.writeUnsigned(known_generation);
    writer.writeUnsigned(2); writer.writeBytes(operation_id.bytes, 16);
    return writer.ok() && client.client_channel.seal(
        static_cast<uint16_t>(rangelink::protocol::MessageType::StatusQuery),
        0, request_id, body, writer.size(), output, capacity, length
    ) == SecureRecordStatus::Ok;
}

bool sealSessionRequest(
    SecureClientFixture &client,
    const RequestId &request_id,
    const PersistentRegistration &registration,
    uint8_t nonce_seed,
    uint8_t *output,
    size_t capacity,
    size_t &length,
    uint8_t preamble_index = 9
) {
    uint8_t nonce[32] = {};
    for (size_t index = 0; index < sizeof(nonce); ++index) {
        nonce[index] = static_cast<uint8_t>(nonce_seed + index);
    }
    const uint8_t phone_address[2] = {0x14, 0x72};
    uint8_t body[512] = {};
    CborWriter writer(body, sizeof(body));
    writer.writeMapHeader(10);
    writer.writeUnsigned(0); writer.writeBytes(client.device_id.bytes, 16);
    writer.writeUnsigned(1); writer.writeBytes(registration.registration_id.bytes, 16);
    writer.writeUnsigned(2); writer.writeUnsigned(registration.credential_generation);
    writer.writeUnsigned(3); writer.writeBytes(nonce, 32);
    writer.writeUnsigned(4); writer.writeBytes(phone_address, sizeof(phone_address));
    writer.writeUnsigned(5); writer.writeUnsigned(9);
    writer.writeUnsigned(6); writer.writeUnsigned(preamble_index);
    writer.writeUnsigned(7); writer.writeArrayHeader(1);
    writer.writeUnsigned(rangelink::protocol::kProductionAndroidxConfigId);
    writer.writeUnsigned(8); writer.writeBytes(client.capability_digest, 32);
    writer.writeUnsigned(9);
    writer.writeText(rangelink::protocol::kProductionFiraProfile,
                     strlen(rangelink::protocol::kProductionFiraProfile));
    return writer.ok() && client.client_channel.seal(
        static_cast<uint16_t>(rangelink::protocol::MessageType::SessionRequest),
        0, request_id, body, writer.size(), output, capacity, length
    ) == SecureRecordStatus::Ok;
}

struct SessionOfferBody {
    FixedBytes<16> session_handle;
    uint8_t offer_hash[32];
    uint32_t credential_generation;
};

bool parseSessionOffer(const OpenedRecord &opened, SessionOfferBody &offer) {
    memset(&offer, 0, sizeof(offer));
    CborReader reader(opened.body, opened.body_length);
    size_t fields = 0;
    uint64_t value = 0;
    if (reader.readMapHeader(fields) != CborStatus::Ok || fields != 19) return false;
    for (uint64_t key = 0; key <= 18; ++key) {
        if (!readExpectedKey(reader, key)) return false;
        if (key == 2) {
            if (reader.readUnsigned(value) != CborStatus::Ok || value > UINT32_MAX) return false;
            offer.credential_generation = static_cast<uint32_t>(value);
        } else if (key == 3) {
            if (!readBytesExact(reader, offer.session_handle.bytes, 16)) return false;
        } else if (key == 18) {
            if (!readBytesExact(reader, offer.offer_hash, 32)) return false;
        } else if (reader.skip() != CborStatus::Ok) {
            return false;
        }
    }
    return reader.finished();
}

bool sealSessionAccept(
    SecureClientFixture &client,
    const RequestId &request_id,
    const SessionOfferBody &offer,
    uint64_t accepted_at_ms,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    uint8_t tbs_body[256] = {};
    CborWriter tbs_writer(tbs_body, sizeof(tbs_body));
    tbs_writer.writeMapHeader(5);
    tbs_writer.writeUnsigned(0); tbs_writer.writeBytes(offer.session_handle.bytes, 16);
    tbs_writer.writeUnsigned(1); tbs_writer.writeBytes(offer.offer_hash, 32);
    tbs_writer.writeUnsigned(2); tbs_writer.writeUnsigned(offer.credential_generation);
    tbs_writer.writeUnsigned(3);
    tbs_writer.writeText(rangelink::protocol::kProductionFiraProfile,
                         strlen(rangelink::protocol::kProductionFiraProfile));
    tbs_writer.writeUnsigned(4); tbs_writer.writeUnsigned(accepted_at_ms);
    if (!tbs_writer.ok()) return false;
    RecordHeader header = {};
    header.major = rangelink::protocol::kV2Major;
    header.minor = rangelink::protocol::kV2Minor;
    header.message_type = static_cast<uint16_t>(
        rangelink::protocol::MessageType::SessionAccept);
    header.flags = static_cast<uint16_t>(rangelink::protocol::RecordFlag::Encrypted);
    header.request_id = request_id;
    header.sequence = client.client_channel.nextTransmitSequence();
    uint8_t tbs_record[512] = {};
    size_t tbs_length = 0;
    if (!recordWithBody(header, tbs_body, tbs_writer.size(), tbs_record,
                        sizeof(tbs_record), tbs_length)) return false;
    const ByteSpan acceptance_span = {tbs_record, tbs_length};
    uint8_t acceptance_hash[32] = {};
    if (hashDomainSeparated(
            rangelink::protocol::kSessionAcceptanceHashDomain,
            &acceptance_span, 1, acceptance_hash) != CryptoStatus::Ok) return false;
    uint8_t body[320] = {};
    CborWriter writer(body, sizeof(body));
    writer.writeMapHeader(6);
    writer.writeUnsigned(0); writer.writeBytes(offer.session_handle.bytes, 16);
    writer.writeUnsigned(1); writer.writeBytes(offer.offer_hash, 32);
    writer.writeUnsigned(2); writer.writeUnsigned(offer.credential_generation);
    writer.writeUnsigned(3);
    writer.writeText(rangelink::protocol::kProductionFiraProfile,
                     strlen(rangelink::protocol::kProductionFiraProfile));
    writer.writeUnsigned(4); writer.writeUnsigned(accepted_at_ms);
    writer.writeUnsigned(5); writer.writeBytes(acceptance_hash, 32);
    return writer.ok() && client.client_channel.seal(
        static_cast<uint16_t>(rangelink::protocol::MessageType::SessionAccept),
        0, request_id, body, writer.size(), output, capacity, length
    ) == SecureRecordStatus::Ok;
}

bool sealSessionStop(
    SecureClientFixture &client,
    const RequestId &request_id,
    const FixedBytes<16> &session_handle,
    uint64_t stopped_at_ms,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    uint8_t body[160] = {};
    CborWriter writer(body, sizeof(body));
    writer.writeMapHeader(4);
    writer.writeUnsigned(0); writer.writeBytes(session_handle.bytes, 16);
    writer.writeUnsigned(1); writer.writeUnsigned(1);
    writer.writeUnsigned(2);
    writer.writeUnsigned(static_cast<uint16_t>(rangelink::protocol::ErrorCode::InvalidState));
    writer.writeUnsigned(3); writer.writeUnsigned(stopped_at_ms);
    return writer.ok() && client.client_channel.seal(
        static_cast<uint16_t>(rangelink::protocol::MessageType::SessionStop),
        0, request_id, body, writer.size(), output, capacity, length
    ) == SecureRecordStatus::Ok;
}

struct RenewalFixture {
    MemoryBlobStore blobs;
    AtomicPersistentStore store;
    PersistentState state{};
    BleChannelRenewal renewal;
    BoardBleApplication application;
    RecordingRangingTerminator terminator;
    MemoryRegistrationAccessStore access_store;
    RegistrationAccess access;
    SecureClientFixture client;
    BleApplicationConnectionState connection;
    StatusBody registration{};
    ProductionBleSession before{};
    uint8_t token[32]{};
    uint8_t context_nonce[32]{};
    uint8_t request[2048]{}, response[2048]{}, plain[2048]{};
    size_t request_length = 0, response_length = 0;
    OpenedRecord opened{};
    uint64_t now = UINT64_C(1700000000000);
    uint32_t next_request = 1;
    size_t active_index = 0;
    size_t expected_terminations = 0;
    SecureClientFixture *selected_client = nullptr;
    BleApplicationConnectionState *selected_connection = nullptr;
    SecureClientFixture &peer() { return selected_client != nullptr ? *selected_client : client; }
    BleApplicationConnectionState &scope() { return selected_connection != nullptr ? *selected_connection : connection; }
    void selectPeer(SecureClientFixture &selected, BleApplicationConnectionState &selected_scope, size_t index) {
        selected_client = &selected; selected_connection = &selected_scope; active_index = index;
        registration.registration_id = state.registrations[index].registration_id;
        registration.credential_generation = state.registrations[index].credential_generation;
        before = *application.sessionAt(index);
    }

    RequestId id() {
        RequestId result = fixedValue<RequestId>(0xb7);
        writeBe32(result.bytes + 12, next_request++);
        return result;
    }
    bool deliver(SecureClientFixture &peer, BleApplicationConnectionState &scope,
                 BleApplicationStatus expected = BleApplicationStatus::Ok) {
        RL_CHECK_EQ(application.process(peer.board, scope, request, request_length, ++now,
            response, sizeof(response), response_length), expected);
        RL_CHECK(openApplicationResponse(peer, response, response_length, plain, sizeof(plain), opened));
        return true;
    }
    bool exchange(uint16_t type, const uint8_t *body, size_t length,
                  BleApplicationStatus expected = BleApplicationStatus::Ok) {
        RL_CHECK_EQ(peer().client_channel.seal(type, 0, id(), body, length,
            request, sizeof(request), request_length), SecureRecordStatus::Ok);
        return deliver(peer(), scope(), expected);
    }
    bool startRanging(SecureClientFixture &peer, BleApplicationConnectionState &scope, size_t index = SIZE_MAX) {
        if (index == SIZE_MAX) index = active_index;
        RL_CHECK(sealSessionRequest(peer, id(), state.registrations[index],
            static_cast<uint8_t>(next_request), request, sizeof(request), request_length));
        RL_CHECK(deliver(peer, scope));
        SessionOfferBody offer{};
        RL_CHECK(parseSessionOffer(opened, offer));
        RL_CHECK(sealSessionAccept(peer, id(), offer, now, request, sizeof(request), request_length));
        RL_CHECK(deliver(peer, scope));
        RL_CHECK(application.acknowledgeSessionStarted(index, application.sessionAt(index)->start_generation, now));
        return true;
    }
    bool initialize(bool uwb = true) {
        initializeEmptyState(state, 9021);
        RL_CHECK(initializeBoardIdentity(state.provisioning));
        RL_CHECK_EQ(store.commit(blobs, state), StateCodecStatus::Ok);
        terminator.application = &application;
        RL_CHECK(application.begin(state, store, blobs, terminator));
        application.setChannelRenewal(renewal);
        RL_CHECK(client.establish(state.provisioning, now, nullptr, nullptr, nullptr, nullptr, uwb));
        const uint8_t password_key[32] = {0x71};
        RL_CHECK(access.begin(access_store));
        RL_CHECK(access.configure(password_key));
        access.tick(100);
        RL_CHECK(access.openWindow());
        application.setRegistrationAccess(access);
        uint8_t body[64]{};
        CborWriter unlock(body, sizeof(body));
        unlock.writeMapHeader(1); unlock.writeUnsigned(0); unlock.writeBytes(password_key, 32);
        RL_CHECK(exchange(static_cast<uint16_t>(rangelink::protocol::MessageType::RegistrationUnlock), body, unlock.size()));
        RL_CHECK(sealRegistrationRequest(client, id(), id(), now, request, sizeof(request), request_length));
        RL_CHECK(deliver(client, connection));
        RL_CHECK(parseStatusBody(opened, registration));
        RL_CHECK_EQ(registration.state, PersistentRegistrationState::Approved);
        if (!uwb) return true;
        RL_CHECK(startRanging(client, connection));
        CborWriter query(body, sizeof(body));
        query.writeMapHeader(1); query.writeUnsigned(0); query.writeUnsigned(1);
        RL_CHECK(exchange(static_cast<uint16_t>(rangelink::protocol::MessageType::ChannelRenewalQuery), body, query.size()));
        RL_CHECK(connection.renewal_negotiated);
        RL_CHECK_EQ(opened.header.message_type,
            static_cast<uint16_t>(rangelink::protocol::MessageType::ChannelRenewalCapabilities));
        before = *application.sessionAt(active_index);
        return true;
    }
    bool attachSecond(SecureClientFixture &second, BleApplicationConnectionState &second_scope) {
        SecureClientFixture identity;
        identity.device_id = fixedValue<DeviceId>(93);
        RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(identity.client_identity_private,
            identity.client_identity_public), CryptoStatus::Ok);
        RL_CHECK(second.establish(state.provisioning, ++now, &identity));
        selected_client = &second; selected_connection = &second_scope; active_index = 1;
        const uint8_t password_key[32] = {0x71};
        uint8_t body[64]{}; CborWriter unlock(body, sizeof(body));
        unlock.writeMapHeader(1); unlock.writeUnsigned(0); unlock.writeBytes(password_key, 32);
        RL_CHECK(exchange(static_cast<uint16_t>(rangelink::protocol::MessageType::RegistrationUnlock), body, unlock.size()));
        RL_CHECK(sealRegistrationRequest(second, id(), id(), now, request, sizeof(request), request_length));
        RL_CHECK(deliver(second, second_scope));
        StatusBody status{}; RL_CHECK(parseStatusBody(opened, status));
        RL_CHECK_EQ(status.state, PersistentRegistrationState::Approved);
        RL_CHECK(fixedBytesEqual(state.registrations[1].device_id, second.device_id));
        RL_CHECK(startRanging(second, second_scope, 1));
        CborWriter query(body, sizeof(body)); query.writeMapHeader(1);
        query.writeUnsigned(0); query.writeUnsigned(1);
        RL_CHECK(exchange(static_cast<uint16_t>(rangelink::protocol::MessageType::ChannelRenewalQuery), body, query.size()));
        RL_CHECK(second_scope.renewal_negotiated);
        selectPeer(client, connection, 0);
        return true;
    }
    bool queueFreshHello() {
        RL_CHECK(makeContext());
        uint8_t private_key[32]{}, public_key[65]{}, signature[64]{}, hello[160]{};
        RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(private_key, public_key), CryptoStatus::Ok);
        const ByteSpan parts[] = {{context_nonce, 32}, {public_key, 65}};
        RL_CHECK_EQ(signDomainSeparated(peer().client_identity_private,
            rangelink::protocol::kBleRenewalClientSignatureDomain, parts, 2, signature), CryptoStatus::Ok);
        CborWriter writer(hello, sizeof(hello)); writer.writeMapHeader(2);
        writer.writeUnsigned(0); writer.writeBytes(public_key, 65);
        writer.writeUnsigned(1); writer.writeBytes(signature, 64);
        CryptoProvider::secureZero(private_key, sizeof(private_key));
        return renewalRequest(0, hello, writer.size());
    }
    bool expectResultState(uint64_t expected) {
        CborReader reader(opened.body, opened.body_length); size_t fields = 0; uint64_t value = 0;
        RL_CHECK_EQ(reader.readMapHeader(fields), CborStatus::Ok); RL_CHECK_EQ(fields, 4U);
        RL_CHECK(readExpectedKey(reader, 0)); RL_CHECK_EQ(reader.skip(), CborStatus::Ok);
        RL_CHECK(readExpectedKey(reader, 1)); RL_CHECK_EQ(reader.skip(), CborStatus::Ok);
        RL_CHECK(readExpectedKey(reader, 2)); RL_CHECK_EQ(reader.readUnsigned(value), CborStatus::Ok);
        RL_CHECK_EQ(value, expected);
        return true;
    }
    bool makeContext() {
        RL_CHECK_EQ(CryptoProvider::randomBytes(token, sizeof(token)), CryptoStatus::Ok);
        uint8_t generation[4]{};
        writeBe32(generation, registration.credential_generation);
        const ByteSpan parts[] = {{peer().board.secureChannelBinding(), 32}, {token, 32},
            {peer().device_id.bytes, 16}, {registration.registration_id.bytes, 16},
            {generation, sizeof(generation)}, {before.session_handle.bytes, 16}};
        RL_CHECK_EQ(hashDomainSeparated(rangelink::protocol::kBleRenewalContextDomain,
            parts, 6, context_nonce), CryptoStatus::Ok);
        return true;
    }
    bool renewalRequest(uint8_t phase, const uint8_t *inner, size_t inner_length,
                        BleApplicationStatus expected = BleApplicationStatus::Ok) {
        uint8_t body[1400]{};
        CborWriter writer(body, sizeof(body));
        writer.writeMapHeader(6);
        writer.writeUnsigned(0); writer.writeBytes(token, 32);
        writer.writeUnsigned(1); writer.writeUnsigned(phase);
        writer.writeUnsigned(2); writer.writeBytes(registration.registration_id.bytes, 16);
        writer.writeUnsigned(3); writer.writeUnsigned(registration.credential_generation);
        writer.writeUnsigned(4); writer.writeBytes(before.session_handle.bytes, 16);
        writer.writeUnsigned(5); writer.writeBytes(inner, inner_length);
        RL_CHECK(writer.ok());
        return exchange(static_cast<uint16_t>(rangelink::protocol::MessageType::ChannelRenewalRequest), body, writer.size(), expected);
    }
    static bool innerExchange(void *context, bool hello, const uint8_t *inner, size_t inner_length,
                              uint8_t *result, size_t capacity, size_t &result_length) {
        auto &fixture = *static_cast<RenewalFixture *>(context);
        RL_CHECK(fixture.renewalRequest(hello ? 0 : 1, inner, inner_length));
        // The active authority and UWB material remain usable while crypto is queued.
        RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[fixture.active_index],
            fixture.application.sessionAt(fixture.active_index), fixture.active_index, fixture.now));
        RL_CHECK(memcmp(&fixture.before.psts, &fixture.application.sessionAt(fixture.active_index)->psts,
            sizeof(fixture.before.psts)) == 0);
        RL_CHECK_EQ(fixture.terminator.calls, fixture.expected_terminations);
        // Verification, key generation, signing and ECDH return their task
        // stack between operations. A live ranging socket can progress then.
        for (unsigned step = 0; step < 4; ++step) {
            BleRenewalMemoryGate::reserveWorkerStack(true);
            fixture.renewal.executePendingWork();
            fixture.renewal.tick(fixture.application, fixture.now);
            {
                ScopedTlsRecordMemoryLease tls;
                RL_CHECK(tls.valid());
            }
            RL_CHECK_EQ(fixture.terminator.calls, fixture.expected_terminations);
            if (step < 3) {
                RL_CHECK(fixture.renewalRequest(2, nullptr, 0));
                fixture.now += 40;
                fixture.renewal.tick(fixture.application, fixture.now);
            }
        }
        RL_CHECK(fixture.renewalRequest(2, nullptr, 0));
        CborReader reader(fixture.opened.body, fixture.opened.body_length);
        size_t fields = 0;
        uint64_t value = 0;
        uint8_t echoed[32]{};
        const uint8_t *encoded = nullptr;
        RL_CHECK_EQ(reader.readMapHeader(fields), CborStatus::Ok);
        RL_CHECK_EQ(fields, 4U);
        RL_CHECK(readExpectedKey(reader, 0));
        RL_CHECK(readBytesExact(reader, echoed, 32));
        RL_CHECK(memcmp(echoed, fixture.token, 32) == 0);
        RL_CHECK(readExpectedKey(reader, 1));
        RL_CHECK_EQ(reader.readUnsigned(value), CborStatus::Ok);
        RL_CHECK_EQ(value, 2U);
        RL_CHECK(readExpectedKey(reader, 2));
        RL_CHECK_EQ(reader.readUnsigned(value), CborStatus::Ok);
        RL_CHECK_EQ(value, 1U);
        RL_CHECK(readExpectedKey(reader, 3));
        RL_CHECK_EQ(reader.readBytes(encoded, result_length), CborStatus::Ok);
        RL_CHECK(reader.finished() && result_length <= capacity);
        memcpy(result, encoded, result_length);
        return true;
    }
    bool prepare(SecureClientFixture &candidate, bool advance = true) {
        if (advance) now += 240000;
        RL_CHECK(makeContext());
        RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(candidate.client_ephemeral_private,
            candidate.client_ephemeral_public), CryptoStatus::Ok);
        const ByteSpan signed_parts[] = {{context_nonce, 32}, {candidate.client_ephemeral_public, 65}};
        uint8_t signature[64]{}, hello[160]{}, server[256]{}, tbs[256]{}, server_ephemeral[65]{}, nonce[32]{}, connection_id[4]{};
        RL_CHECK_EQ(signDomainSeparated(peer().client_identity_private,
            rangelink::protocol::kBleRenewalClientSignatureDomain, signed_parts, 2, signature), CryptoStatus::Ok);
        CborWriter hello_writer(hello, sizeof(hello));
        hello_writer.writeMapHeader(2);
        hello_writer.writeUnsigned(0); hello_writer.writeBytes(candidate.client_ephemeral_public, 65);
        hello_writer.writeUnsigned(1); hello_writer.writeBytes(signature, 64);
        size_t server_length = 0;
        RL_CHECK(innerExchange(this, true, hello, hello_writer.size(), server, sizeof(server), server_length));
        CborReader reader(server, server_length);
        size_t fields = 0; uint64_t expiry = 0;
        RL_CHECK_EQ(reader.readMapHeader(fields), CborStatus::Ok); RL_CHECK_EQ(fields, 5U);
        RL_CHECK(readExpectedKey(reader, 0)); RL_CHECK(readBytesExact(reader, server_ephemeral, 65));
        RL_CHECK(readExpectedKey(reader, 1)); RL_CHECK(readBytesExact(reader, nonce, 32));
        RL_CHECK(readExpectedKey(reader, 2)); RL_CHECK(readBytesExact(reader, connection_id, 4));
        RL_CHECK(readExpectedKey(reader, 3)); RL_CHECK_EQ(reader.readUnsigned(expiry), CborStatus::Ok);
        RL_CHECK(readExpectedKey(reader, 4)); RL_CHECK(readBytesExact(reader, signature, 64));
        RL_CHECK(reader.finished());
        CborWriter writer(tbs, sizeof(tbs)); writer.writeMapHeader(4);
        writer.writeUnsigned(0); writer.writeBytes(server_ephemeral, 65);
        writer.writeUnsigned(1); writer.writeBytes(nonce, 32);
        writer.writeUnsigned(2); writer.writeBytes(connection_id, 4);
        writer.writeUnsigned(3); writer.writeUnsigned(expiry);
        const ByteSpan server_parts[] = {{context_nonce, 32}, {hello, hello_writer.size()}, {tbs, writer.size()}};
        RL_CHECK_EQ(verifyDomainSeparated(state.provisioning.board_identity_public_key,
            rangelink::protocol::kBleRenewalServerSignatureDomain, server_parts, 3, signature), CryptoStatus::Ok);
        HandshakeInputs inputs{};
        const ByteSpan transcript_parts[] = {{context_nonce, 32}, {hello, hello_writer.size()}, {server, server_length}};
        RL_CHECK_EQ(hashDomainSeparated(rangelink::protocol::kBleRenewalTranscriptDomain,
            transcript_parts, 3, inputs.hello_transcript_hash), CryptoStatus::Ok);
        RL_CHECK_EQ(CryptoProvider::p256Ecdh(candidate.client_ephemeral_private, server_ephemeral,
            inputs.ecdh_shared_secret), CryptoStatus::Ok);
        memcpy(inputs.client_nonce, context_nonce, 32); memcpy(inputs.server_nonce, nonce, 32);
        inputs.connection_id = readBe32(connection_id);
        RL_CHECK_EQ(deriveChannelSecrets(inputs, candidate.secrets), CryptoStatus::Ok);
        const ByteSpan binding_parts[] = {{inputs.hello_transcript_hash, 32}, {candidate.secrets.secure_channel_id, 16}};
        RL_CHECK_EQ(hashDomainSeparated(rangelink::protocol::kBleRenewalBindingDomain,
            binding_parts, 2, candidate.channel_binding), CryptoStatus::Ok);
        ChannelSecrets directional = candidate.secrets;
        memcpy(directional.client_to_server_key, candidate.secrets.server_to_client_key, 32);
        memcpy(directional.server_to_client_key, candidate.secrets.client_to_server_key, 32);
        RL_CHECK(candidate.client_channel.install(directional));
        CryptoProvider::secureZero(&directional, sizeof(directional));
        CryptoProvider::secureZero(&inputs, sizeof(inputs));
        RL_CHECK_EQ(application.sessionAt(active_index)->channel_expires_at_ms, before.channel_expires_at_ms);
        RL_CHECK(memcmp(&before.psts, &application.sessionAt(active_index)->psts, sizeof(before.psts)) == 0);
        RL_CHECK_EQ(terminator.calls, expected_terminations);
        return true;
    }
    bool sealCommit(SecureClientFixture &candidate) {
        uint8_t body[128]{};
        CborWriter writer(body, sizeof(body));
        writer.writeMapHeader(3);
        writer.writeUnsigned(0); writer.writeBytes(token, 32);
        writer.writeUnsigned(1); writer.writeBytes(peer().board.secureChannelBinding(), 32);
        writer.writeUnsigned(2); writer.writeBytes(candidate.channel_binding, 32);
        RL_CHECK(writer.ok());
        RL_CHECK_EQ(candidate.client_channel.seal(
            static_cast<uint16_t>(rangelink::protocol::MessageType::ChannelRenewalCommit),
            0, id(), body, writer.size(), request, sizeof(request), request_length), SecureRecordStatus::Ok);
        return true;
    }
    bool complete(SecureClientFixture &candidate, bool lose_commit_result) {
        RL_CHECK(sealCommit(candidate));
        RL_CHECK_EQ(application.process(peer().board, scope(), request, request_length, ++now,
            response, sizeof(response), response_length), BleApplicationStatus::Ok);
        RL_CHECK(scope().renewal_confirm_pending);
        RL_CHECK(application.sessionAt(active_index)->channel_expires_at_ms > before.channel_expires_at_ms);
        RL_CHECK(memcmp(&before.psts, &application.sessionAt(active_index)->psts, sizeof(before.psts)) == 0);
        RL_CHECK(fixedBytesEqual(before.session_handle, application.sessionAt(active_index)->session_handle));
        RL_CHECK_EQ(before.start_generation, application.sessionAt(active_index)->start_generation);
        RL_CHECK_EQ(terminator.calls, expected_terminations);
        if (lose_commit_result) {
            uint8_t first[256]{};
            const size_t first_length = response_length;
            RL_CHECK(first_length <= sizeof(first));
            memcpy(first, response, first_length);
            RL_CHECK_EQ(application.process(peer().board, scope(), request, request_length, ++now,
                response, sizeof(response), response_length), BleApplicationStatus::ExactDuplicate);
            RL_CHECK_EQ(first_length, response_length);
            RL_CHECK(memcmp(first, response, first_length) == 0);
        }
        RL_CHECK(openApplicationResponse(candidate, response, response_length, plain, sizeof(plain), opened));
        RL_CHECK_EQ(opened.header.sequence, 1U);
        RL_CHECK_EQ(opened.header.message_type,
            static_cast<uint16_t>(rangelink::protocol::MessageType::ChannelRenewalCommitted));
        uint8_t body[96]{};
        CborWriter writer(body, sizeof(body));
        writer.writeMapHeader(2);
        writer.writeUnsigned(0); writer.writeBytes(token, 32);
        writer.writeUnsigned(1); writer.writeBytes(candidate.channel_binding, 32);
        RL_CHECK_EQ(candidate.client_channel.seal(
            static_cast<uint16_t>(rangelink::protocol::MessageType::ChannelRenewalConfirm),
            0, id(), body, writer.size(), request, sizeof(request), request_length), SecureRecordStatus::Ok);
        RL_CHECK_EQ(application.process(peer().board, scope(), request, request_length, ++now,
            response, sizeof(response), response_length), BleApplicationStatus::Ok);
        RL_CHECK(openApplicationResponse(candidate, response, response_length, plain, sizeof(plain), opened));
        RL_CHECK(!scope().renewal_confirm_pending);
        RL_CHECK(peer().client_channel.adopt(candidate.client_channel));
        memcpy(peer().channel_binding, candidate.channel_binding, 32);
        return true;
    }
};

} // namespace

bool testBleRangingUsesCurrentAuthenticatedCapabilities() {
    RenewalFixture fixture;
    RL_CHECK(fixture.initialize(false));
    const PersistentRegistration enrolled = fixture.state.registrations[0];
    fixture.application.disconnect(fixture.client.board);
    fixture.now += UINT64_C(2) * 24U * 60U * 60U * 1000U;
    SecureClientFixture enabled;
    BleApplicationConnectionState enabled_scope;
    RL_CHECK(enabled.establish(fixture.state.provisioning, ++fixture.now, &fixture.client));
    RL_CHECK(!enabled.board.permitsRangingSession(4, 9, 11));
    RL_CHECK(!enabled.board.permitsRangingSession(2, 7, 11));
    RL_CHECK(!enabled.board.permitsRangingSession(2, 9, 13));
    RL_CHECK(memcmp(enabled.capability_digest, enrolled.capability_digest, 32) != 0);
    RL_CHECK(fixture.startRanging(enabled, enabled_scope, 0));
    RL_CHECK(memcmp(&enrolled, &fixture.state.registrations[0], sizeof(enrolled)) == 0);
    fixture.application.disconnect(enabled.board);

    // An authenticated BLE-only reconnect may read registration status, but
    // cannot request UWB using either its new digest or the earlier capable one.
    SecureClientFixture disabled;
    BleApplicationConnectionState disabled_scope;
    RL_CHECK(disabled.establish(fixture.state.provisioning, ++fixture.now,
        &fixture.client, nullptr, nullptr, nullptr, false));
    for (bool forged : {false, true}) {
        if (forged) memcpy(disabled.capability_digest, enabled.capability_digest, 32);
        RL_CHECK(sealSessionRequest(disabled, fixture.id(), fixture.state.registrations[0],
            0x52, fixture.request, sizeof(fixture.request), fixture.request_length));
        RL_CHECK(fixture.deliver(disabled, disabled_scope, BleApplicationStatus::CapabilityMismatch));
        RL_CHECK(fixture.application.sessionAt(0) == nullptr);
    }
    return true;
}

bool testBleChannelRenewalKeepsRangingAndRetriesCommit() {
    RenewalFixture fixture;
    RL_CHECK(fixture.initialize());
    const ProductionBleSession original = fixture.before;
    for (unsigned cycle = 0; cycle < 8; ++cycle) {
        fixture.before = *fixture.application.sessionAt(0);
        SecureClientFixture candidate;
        RL_CHECK(fixture.prepare(candidate));
        RL_CHECK(memcmp(fixture.client.secrets.client_to_server_key, candidate.secrets.client_to_server_key, 32) != 0);
        RL_CHECK(fixture.complete(candidate, true));
        fixture.application.expire(fixture.before.channel_expires_at_ms + 1);
        RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[0],
            fixture.application.sessionAt(0), 0, fixture.before.channel_expires_at_ms + 1));
        RL_CHECK_EQ(fixture.terminator.calls, 0U);
        RL_CHECK(fixedBytesEqual(original.session_handle, fixture.application.sessionAt(0)->session_handle));
        RL_CHECK(memcmp(&original.psts, &fixture.application.sessionAt(0)->psts, sizeof(original.psts)) == 0);
        RL_CHECK_EQ(original.start_generation, fixture.application.sessionAt(0)->start_generation);
    }
    RL_CHECK_EQ(fixture.connection.registration_grant, 0U);
    RL_CHECK_EQ(fixture.state.registrations[0].credential_generation, fixture.registration.credential_generation);
    return true;
}

bool testTlsRecordsWaitForBleRenewalStackRelease() {
    BleRenewalMemoryGate::cancelRuntimeWait();
    BleRenewalMemoryGate::reserveWorkerStack(true);
    for (unsigned operation = 0; operation < 4; ++operation) {
        RL_CHECK(BleRenewalMemoryGate::tryWorker());
        {
            ScopedTlsRecordMemoryLease tls;
            RL_CHECK(!tls.valid());
        }
        BleRenewalMemoryGate::releaseWorker();
        // ECC released its temporary MPIs, but the task stack still occupies
        // INTERNAL heap. TLS must not allocate its record buffer in this gap.
        {
            ScopedTlsRecordMemoryLease tls;
            RL_CHECK(!tls.valid());
            ScopedBleRuntimeMemoryLease ble;
            RL_CHECK(ble.valid());
        }
        // A deferred TLS record must not starve the next crypto operation.
    }
    BleRenewalMemoryGate::reserveWorkerStack(false);
    {
        ScopedTlsRecordMemoryLease tls;
        RL_CHECK(tls.valid());
        RL_CHECK(!BleRenewalMemoryGate::tryWorker());
    }
    RL_CHECK(BleRenewalMemoryGate::tryWorker());
    BleRenewalMemoryGate::releaseWorker();
    RenewalFixture fixture;
    RL_CHECK(fixture.initialize());
    SecureClientFixture candidate;
    RL_CHECK(fixture.prepare(candidate));
    // Native execution has no RTOS stack; model its retained reservation.
    // The LAN owner must reap completed work even without another GATT tick.
    BleRenewalMemoryGate::reserveWorkerStack(true);
    fixture.application.releaseCompletedRenewalTask();
    {
        ScopedTlsRecordMemoryLease tls;
        RL_CHECK(tls.valid());
    }
    RL_CHECK_EQ(fixture.terminator.calls, 0U);
    RL_CHECK_EQ(fixture.application.sessionAt(0)->channel_expires_at_ms,
                fixture.before.channel_expires_at_ms);
    return true;
}

bool testBleRenewalMemoryGatePrioritizesRuntimeWithoutBlockingIt() {
    BleRenewalMemoryGate::cancelRuntimeWait();
    RL_CHECK(BleRenewalMemoryGate::tryWorker());
    {
        ScopedBleRuntimeMemoryLease runtime;
        RL_CHECK(!runtime.valid());
    }
    BleRenewalMemoryGate::releaseWorker();
    RL_CHECK(!BleRenewalMemoryGate::tryWorker()); // Waiting TLS/reentry gets the next opportunity.
    {
        ScopedBleRuntimeMemoryLease runtime;
        RL_CHECK(runtime.valid());
        RL_CHECK(!BleRenewalMemoryGate::tryWorker());
    }
    RL_CHECK(BleRenewalMemoryGate::tryWorker());
    RL_CHECK(!BleRenewalMemoryGate::tryRuntime());
    BleRenewalMemoryGate::cancelRuntimeWait(); // A closed transport must not strand the worker.
    BleRenewalMemoryGate::releaseWorker();
    RL_CHECK(BleRenewalMemoryGate::tryWorker());
    BleRenewalMemoryGate::releaseWorker();
    BleRenewalMemoryGate::reserveForTlsHandshake(true);
    RL_CHECK(!BleRenewalMemoryGate::workerAdmissionAllowed());
    RL_CHECK(!BleRenewalMemoryGate::tryWorker());
    {
        ScopedBleRuntimeMemoryLease runtime;
        RL_CHECK(runtime.valid());
    }
    BleRenewalMemoryGate::reserveForTlsHandshake(false);
    RenewalFixture fixture;
    RL_CHECK(fixture.initialize());
    SecureClientFixture candidate;
    RL_CHECK(fixture.prepare(candidate));
    RL_CHECK(fixture.application.prepareForTlsHandshake());
    RL_CHECK_EQ(fixture.terminator.calls, 0U);
    RL_CHECK_EQ(fixture.application.sessionAt(0)->channel_expires_at_ms, fixture.before.channel_expires_at_ms);
    RL_CHECK(fixture.sealCommit(candidate));
    RL_CHECK(fixture.application.process(fixture.client.board, fixture.connection,
        fixture.request, fixture.request_length, ++fixture.now, fixture.response,
        sizeof(fixture.response), fixture.response_length) != BleApplicationStatus::Ok);
    RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[0],
        fixture.application.sessionAt(0), 0, fixture.now));
    return true;
}

bool testBleChannelRenewalContextProofAndQueuedCancellation() {
    for (unsigned scenario = 0; scenario < 2; ++scenario) {
        RenewalFixture fixture;
        RL_CHECK(fixture.initialize());
        fixture.now += 240000;
        RL_CHECK(fixture.makeContext());
        uint8_t ephemeral_private[32]{}, ephemeral_public[65]{}, signature[64]{}, hello[160]{};
        RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(ephemeral_private, ephemeral_public), CryptoStatus::Ok);
        if (scenario == 0) fixture.context_nonce[0] ^= 1;
        const ByteSpan parts[] = {{fixture.context_nonce, 32}, {ephemeral_public, 65}};
        RL_CHECK_EQ(signDomainSeparated(fixture.client.client_identity_private,
            rangelink::protocol::kBleRenewalClientSignatureDomain, parts, 2, signature), CryptoStatus::Ok);
        CborWriter writer(hello, sizeof(hello)); writer.writeMapHeader(2);
        writer.writeUnsigned(0); writer.writeBytes(ephemeral_public, 65);
        writer.writeUnsigned(1); writer.writeBytes(signature, 64);
        RL_CHECK(fixture.renewalRequest(0, hello, writer.size()));
        if (scenario == 0) {
            fixture.renewal.executePendingWork();
            RL_CHECK(fixture.renewalRequest(2, nullptr, 0, BleApplicationStatus::Unauthorized));
            RL_CHECK_EQ(fixture.before.channel_expires_at_ms, fixture.application.sessionAt(0)->channel_expires_at_ms);
            RL_CHECK_EQ(fixture.terminator.calls, 0U);
        } else {
            fixture.renewal.executePendingWork(); // cancel while between ECC steps
            fixture.application.disconnect(fixture.client.board);
            fixture.client.board.reset();
            fixture.renewal.executePendingWork(); // Cancelled work cannot publish a stale candidate.
            SecureClientFixture reentered;
            BleApplicationConnectionState scope;
            RL_CHECK(reentered.establish(fixture.state.provisioning, ++fixture.now, &fixture.client));
            RL_CHECK(fixture.startRanging(reentered, scope));
            RL_CHECK(!fixedBytesEqual(fixture.before.session_handle, fixture.application.sessionAt(0)->session_handle));
        }
        RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[0],
            fixture.application.sessionAt(0), 0, fixture.now));
    }
    return true;
}

bool testBleChannelRenewalTwoPhonesShareWorkerAndRecoverIndependently() {
    for (unsigned scenario = 0; scenario < 3; ++scenario) {
        RenewalFixture fixture;
        RL_CHECK(fixture.initialize());
        SecureClientFixture second;
        BleApplicationConnectionState second_scope;
        RL_CHECK(fixture.attachSecond(second, second_scope));
        const ProductionBleSession original_first = *fixture.application.sessionAt(0);
        const ProductionBleSession original_second = *fixture.application.sessionAt(1);
        SecureClientFixture first_candidate;
        RL_CHECK(fixture.prepare(first_candidate));
        const uint64_t transaction_start = fixture.now;
        uint8_t first_token[32]{}; memcpy(first_token, fixture.token, 32);
        fixture.selectPeer(second, second_scope, 1);
        RL_CHECK(fixture.queueFreshHello());
        RL_CHECK(fixture.expectResultState(2)); // One board-wide worker; both current leases remain valid.
        RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[0], fixture.application.sessionAt(0), 0, fixture.now));
        RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[1], fixture.application.sessionAt(1), 1, fixture.now));
        if (scenario == 1) {
            fixture.application.disconnect(second.board);
            second.board.reset();
            RL_CHECK_EQ(fixture.terminator.calls, 1U);
            fixture.expected_terminations = 1;
            SecureClientFixture reentered;
            BleApplicationConnectionState reentered_scope;
            RL_CHECK(reentered.establish(fixture.state.provisioning, ++fixture.now, &second));
            RL_CHECK(fixture.startRanging(reentered, reentered_scope, 1));
            fixture.selectPeer(fixture.client, fixture.connection, 0);
            memcpy(fixture.token, first_token, 32);
            RL_CHECK(fixture.complete(first_candidate, true));
            RL_CHECK(!fixedBytesEqual(original_second.session_handle, fixture.application.sessionAt(1)->session_handle));
        } else if (scenario == 2) {
            fixture.application.disconnect(fixture.client.board);
            fixture.client.board.reset();
            RL_CHECK_EQ(fixture.terminator.calls, 1U);
            fixture.expected_terminations = 1;
            SecureClientFixture second_candidate;
            RL_CHECK(fixture.prepare(second_candidate, false));
            RL_CHECK(fixture.complete(second_candidate, true));
            RL_CHECK(fixture.now < transaction_start + rangelink::protocol::kBleRenewalTransactionLifetimeMs);
            SecureClientFixture reentered;
            BleApplicationConnectionState reentered_scope;
            RL_CHECK(reentered.establish(fixture.state.provisioning, ++fixture.now, &fixture.client));
            RL_CHECK(fixture.startRanging(reentered, reentered_scope, 0));
            RL_CHECK(!fixedBytesEqual(original_first.session_handle, fixture.application.sessionAt(0)->session_handle));
        } else {
            fixture.selectPeer(fixture.client, fixture.connection, 0);
            memcpy(fixture.token, first_token, 32);
            RL_CHECK(fixture.complete(first_candidate, true));
            fixture.selectPeer(second, second_scope, 1);
            SecureClientFixture second_candidate;
            RL_CHECK(fixture.prepare(second_candidate, false));
            RL_CHECK(fixture.complete(second_candidate, true));
        }
        for (size_t index = 0; index < 2; ++index) {
            RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[index],
                fixture.application.sessionAt(index), index, original_first.channel_expires_at_ms + 1));
            if ((scenario == 1 && index == 1) || (scenario == 2 && index == 0)) continue;
            const auto &original = index == 0 ? original_first : original_second;
            RL_CHECK(fixedBytesEqual(original.session_handle, fixture.application.sessionAt(index)->session_handle));
            RL_CHECK(memcmp(&original.psts, &fixture.application.sessionAt(index)->psts, sizeof(original.psts)) == 0);
            RL_CHECK_EQ(original.start_generation, fixture.application.sessionAt(index)->start_generation);
        }
    }
    return true;
}

bool testBleChannelRenewalCannotRestoreRevokedAuthority() {
    RenewalFixture fixture;
    RL_CHECK(fixture.initialize());
    SecureClientFixture candidate;
    RL_CHECK(fixture.prepare(candidate));
    RL_CHECK(fixture.sealCommit(candidate));
    LanRegistrationDecisionRequest revoke{};
    const auto &record = fixture.state.registrations[0];
    RL_CHECK_EQ(makeLanRecordId(fixture.state.provisioning.board_id,
        record.registration_id, revoke.record_id), LanStatus::Ok);
    revoke.decision_id = fixture.id();
    revoke.registration_id = record.registration_id;
    revoke.device_id = record.device_id;
    revoke.action = LanRegistrationAction::Revoke;
    revoke.expected_status_generation = record.status_generation;
    revoke.policy_revision = record.policy_revision;
    const uint8_t operation_hash[32] = {0x67};
    LanControlOutcome outcome{};
    RL_CHECK_EQ(applyLanRegistrationDecision(fixture.state, fixture.store, fixture.blobs,
        fixture.application, fixture.terminator, revoke, operation_hash, ++fixture.now, outcome), LanStatus::Ok);
    RL_CHECK(fixture.application.sessionAt(0) == nullptr);
    RL_CHECK(fixture.terminator.calls > 0);
    RL_CHECK(fixture.application.process(fixture.client.board, fixture.connection,
        fixture.request, fixture.request_length, ++fixture.now,
        fixture.response, sizeof(fixture.response), fixture.response_length) != BleApplicationStatus::Ok);
    RL_CHECK(fixture.application.sessionAt(0) == nullptr);
    RL_CHECK_EQ(fixture.state.registrations[0].state, PersistentRegistrationState::Revoked);
    return true;
}

bool testBleChannelRenewalDisconnectAllowsImmediateFreshRanging() {
    RenewalFixture fixture;
    RL_CHECK(fixture.initialize());
    SecureClientFixture candidate;
    RL_CHECK(fixture.prepare(candidate));
    RL_CHECK(fixture.sealCommit(candidate));
    uint8_t stale_commit[256]{};
    const size_t stale_length = fixture.request_length;
    RL_CHECK(stale_length <= sizeof(stale_commit));
    memcpy(stale_commit, fixture.request, stale_length);
    fixture.application.disconnect(fixture.client.board);
    fixture.client.board.reset();
    fixture.connection.reset();
    RL_CHECK(fixture.application.sessionAt(0) == nullptr);
    // Return immediately, before the old 5-minute channel or 15-second
    // renewal deadline. Reuse only the registered identity, never session keys.
    SecureClientFixture reentered;
    BleApplicationConnectionState reentered_scope;
    RL_CHECK(reentered.establish(fixture.state.provisioning, ++fixture.now, &fixture.client));
    RL_CHECK(fixture.startRanging(reentered, reentered_scope));
    RL_CHECK(!fixedBytesEqual(fixture.before.session_handle,
        fixture.application.sessionAt(0)->session_handle));
    RL_CHECK(memcmp(&fixture.before.psts, &fixture.application.sessionAt(0)->psts, sizeof(fixture.before.psts)) != 0);
    RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[0],
        fixture.application.sessionAt(0), 0, fixture.now));
    RL_CHECK(fixture.application.process(reentered.board, reentered_scope, stale_commit, stale_length,
        ++fixture.now, fixture.response, sizeof(fixture.response), fixture.response_length) != BleApplicationStatus::Ok);
    RL_CHECK(productionRangingSessionAuthorized(fixture.state.registrations[0],
        fixture.application.sessionAt(0), 0, fixture.now));
    return true;
}

bool testBleChannelRenewalDeadlineAndChangedGenerationRejectCommit() {
    for (unsigned scenario = 0; scenario < 2; ++scenario) {
        const bool expire = scenario != 0;
        RenewalFixture fixture;
        RL_CHECK(fixture.initialize());
        SecureClientFixture candidate;
        RL_CHECK(fixture.prepare(candidate));
        RL_CHECK(fixture.sealCommit(candidate));
        if (expire) fixture.now += rangelink::protocol::kBleRenewalTransactionLifetimeMs + 1;
        else ++fixture.state.registrations[0].status_generation;
        RL_CHECK(fixture.application.process(fixture.client.board, fixture.connection,
            fixture.request, fixture.request_length, ++fixture.now,
            fixture.response, sizeof(fixture.response), fixture.response_length) != BleApplicationStatus::Ok);
        RL_CHECK_EQ(fixture.application.sessionAt(0)->channel_expires_at_ms, fixture.before.channel_expires_at_ms);
        RL_CHECK(memcmp(fixture.application.sessionAt(0)->owner_channel_binding,
            fixture.before.owner_channel_binding, 32) == 0);
        RL_CHECK_EQ(fixture.terminator.calls, 0U);
    }
    return true;
}

bool testBleApplicationRegistrationAndSessionLifecycle() {
    MemoryBlobStore blobs;
    AtomicPersistentStore atomic_store;
    PersistentState state = {};
    initializeEmptyState(state, 9001);
    RL_CHECK(initializeBoardIdentity(state.provisioning));
    RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
    BoardBleApplication application;
    RecordingRangingTerminator ranging_terminator;
    ranging_terminator.application = &application;
    RL_CHECK(application.begin(
        state, atomic_store, blobs, ranging_terminator));

    constexpr uint64_t now_ms = UINT64_C(1700000000000);
    SecureClientFixture client;
    RL_CHECK(client.establish(state.provisioning, now_ms));
    BleApplicationConnectionState connection;

    MemoryRegistrationAccessStore access_store;
    RegistrationAccess access;
    const uint8_t registration_key[32] = {0x29};
    RL_CHECK(access.begin(access_store));
    RL_CHECK(access.configure(registration_key));
    application.setRegistrationAccess(access);
    access.tick(100);
    RL_CHECK(access.openWindow());
    // An authenticated phone and an open physical window are insufficient:
    // registration must not write any record before the password exchange.
    {
        uint8_t denied_request[2048] = {};
        uint8_t denied_response[2048] = {};
        uint8_t denied_plaintext[512] = {};
        size_t denied_length = 0, denied_response_length = 0;
        const uint64_t revision_before = state.board_revision;
        RL_CHECK(sealRegistrationRequest(client, fixedValue<RequestId>(108),
            fixedValue<RequestId>(98), now_ms + 1, denied_request,
            sizeof(denied_request), denied_length));
        RL_CHECK(application.process(client.board, connection,
            denied_request, denied_length, now_ms + 1,
            denied_response, sizeof(denied_response), denied_response_length)
            == BleApplicationStatus::Forbidden);
        OpenedRecord denied = {};
        RL_CHECK(openApplicationResponse(client, denied_response, denied_response_length,
            denied_plaintext, sizeof(denied_plaintext), denied));
        RL_CHECK(denied.header.message_type == static_cast<uint16_t>(rangelink::protocol::MessageType::Error));
        RL_CHECK(state.board_revision == revision_before);
        for (const auto &registration : state.registrations) RL_CHECK(!registration.occupied);
    }
    uint8_t unlock_body[48] = {};
    CborWriter unlock_writer(unlock_body, sizeof(unlock_body));
    unlock_writer.writeMapHeader(1);
    unlock_writer.writeUnsigned(0); unlock_writer.writeBytes(registration_key, 32);
    uint8_t unlock_request[256] = {};
    uint8_t unlock_response[256] = {};
    uint8_t unlock_plaintext[128] = {};
    size_t unlock_length = 0;
    size_t unlock_response_length = 0;
    unlock_body[unlock_writer.size() - 1] ^= 1;
    RL_CHECK(client.client_channel.seal(
        static_cast<uint16_t>(rangelink::protocol::MessageType::RegistrationUnlock),
        0, fixedValue<RequestId>(107), unlock_body, unlock_writer.size(),
        unlock_request, sizeof(unlock_request), unlock_length) == SecureRecordStatus::Ok);
    RL_CHECK(application.process(client.board, connection, unlock_request, unlock_length,
        now_ms + 1, unlock_response, sizeof(unlock_response), unlock_response_length) == BleApplicationStatus::Forbidden);
    OpenedRecord wrong_password = {};
    RL_CHECK(openApplicationResponse(client, unlock_response, unlock_response_length,
        unlock_plaintext, sizeof(unlock_plaintext), wrong_password));
    RL_CHECK(connection.registration_grant == 0);
    unlock_body[unlock_writer.size() - 1] ^= 1;
    // An elapsed physical window is distinct from a rejected password, and
    // the peer receives that reason in an authenticated error response.
    access.tick(100 + kRegistrationWindowMs);
    RL_CHECK(!access.windowOpen());
    RL_CHECK(client.client_channel.seal(
        static_cast<uint16_t>(rangelink::protocol::MessageType::RegistrationUnlock),
        0, fixedValue<RequestId>(109), unlock_body, unlock_writer.size(),
        unlock_request, sizeof(unlock_request), unlock_length) == SecureRecordStatus::Ok);
    RL_CHECK(application.process(client.board, connection, unlock_request, unlock_length,
        now_ms + 1, unlock_response, sizeof(unlock_response), unlock_response_length) == BleApplicationStatus::Expired);
    OpenedRecord expired_unlock = {};
    RL_CHECK(openApplicationResponse(client, unlock_response, unlock_response_length,
        unlock_plaintext, sizeof(unlock_plaintext), expired_unlock));
    RL_CHECK(expired_unlock.header.message_type == static_cast<uint16_t>(rangelink::protocol::MessageType::Error));
    CborReader expired_reader(expired_unlock.body, expired_unlock.body_length);
    size_t expired_fields = 0;
    uint64_t expired_key = 99, expired_code = 0;
    RL_CHECK(expired_reader.readMapHeader(expired_fields) == CborStatus::Ok);
    RL_CHECK(expired_reader.readUnsigned(expired_key) == CborStatus::Ok && expired_key == 0);
    RL_CHECK(expired_reader.readUnsigned(expired_code) == CborStatus::Ok &&
        expired_code == static_cast<uint16_t>(rangelink::protocol::ErrorCode::Expired));
    RL_CHECK(connection.registration_grant == 0);
    for (const auto &registration : state.registrations) RL_CHECK(!registration.occupied);
    RL_CHECK(access.openWindow());
    RL_CHECK(client.client_channel.seal(
        static_cast<uint16_t>(rangelink::protocol::MessageType::RegistrationUnlock),
        0, fixedValue<RequestId>(110), unlock_body, unlock_writer.size(),
        unlock_request, sizeof(unlock_request), unlock_length) == SecureRecordStatus::Ok);
    RL_CHECK(application.process(client.board, connection, unlock_request, unlock_length,
        now_ms + 1, unlock_response, sizeof(unlock_response), unlock_response_length) == BleApplicationStatus::Ok);
    OpenedRecord unlock_opened = {};
    RL_CHECK(openApplicationResponse(client, unlock_response, unlock_response_length,
        unlock_plaintext, sizeof(unlock_plaintext), unlock_opened));
    RL_CHECK(unlock_opened.header.message_type == static_cast<uint16_t>(rangelink::protocol::MessageType::Ack));

    const RequestId registration_operation = fixedValue<RequestId>(101);
    const RequestId registration_transport = fixedValue<RequestId>(111);
    uint8_t request[2048] = {};
    size_t request_length = 0;
    RL_CHECK(sealRegistrationRequest(client, registration_transport,
                                     registration_operation, now_ms + 10U,
                                     request, sizeof(request), request_length));
    uint8_t response[2048] = {};
    size_t response_length = 0;
    const uint64_t initial_board_revision = state.board_revision;
    RL_CHECK_EQ(application.process(
                    client.board, connection, request, request_length, 0,
                    response, sizeof(response), response_length),
                BleApplicationStatus::InvalidArgument);
    RL_CHECK_EQ(response_length, 0U);
    RL_CHECK_EQ(state.board_revision, initial_board_revision);
    RL_CHECK(!state.registrations[0].occupied);
    RL_CHECK_EQ(application.process(
                    client.board, connection, request, request_length, now_ms + 11U,
                    response, sizeof(response), response_length), BleApplicationStatus::Ok);
    uint8_t plaintext[1600] = {};
    OpenedRecord opened = {};
    RL_CHECK(openApplicationResponse(client, response, response_length,
                                     plaintext, sizeof(plaintext), opened));
    RL_CHECK_EQ(opened.header.message_type, static_cast<uint16_t>(
        rangelink::protocol::MessageType::RegistrationStatus));
    StatusBody status = {};
    RL_CHECK(parseStatusBody(opened, status));
    // A valid password/window grant authorizes the new registration in the
    // same durable write. The session tests below need no approval command.
    RL_CHECK_EQ(status.state, PersistentRegistrationState::Approved);
    RL_CHECK_EQ(status.credential_generation, 1U);
    RL_CHECK_EQ(state.registrations[0].pending_expires_at_ms, 0U);
    RL_CHECK(fixedBytesEqual(status.operation_id, registration_operation));
    RL_CHECK(state.registrations[0].occupied);
    RL_CHECK(memcmp(state.registrations[0].capability_digest,
                    client.capability_digest, 32) == 0);

    const uint64_t registered_generation = state.registrations[0].status_generation;
    RL_CHECK_EQ(application.applyRegistrationDecision(
                    status.registration_id, registered_generation,
                    rangelink::production::RegistrationDecision::Approve, 0),
                BleApplicationStatus::InvalidArgument);
    RL_CHECK_EQ(state.registrations[0].state,
                PersistentRegistrationState::Approved);
    RL_CHECK_EQ(state.registrations[0].status_generation,
                registered_generation);

    uint8_t duplicate[2048] = {};
    size_t duplicate_length = 0;
    RL_CHECK_EQ(application.process(
                    client.board, connection, request, request_length, now_ms + 12U,
                    duplicate, sizeof(duplicate), duplicate_length),
                BleApplicationStatus::ExactDuplicate);
    RL_CHECK_EQ(duplicate_length, response_length);
    RL_CHECK(memcmp(duplicate, response, response_length) == 0);

    RL_CHECK_EQ(application.applyRegistrationDecision(
                    status.registration_id, status.status_generation + 1U,
                    rangelink::production::RegistrationDecision::Approve,
                    now_ms + 20U),
                BleApplicationStatus::InvalidState);
    RL_CHECK_EQ(application.applyRegistrationDecision(
                    status.registration_id, status.status_generation,
                    rangelink::production::RegistrationDecision::Approve,
                    now_ms + 20U),
                BleApplicationStatus::InvalidState);
    RL_CHECK_EQ(state.registrations[0].state, PersistentRegistrationState::Approved);
    RL_CHECK_EQ(state.registrations[0].credential_generation, 1U);
    uint64_t approved_generation = state.registrations[0].status_generation;
    RL_CHECK_EQ(application.setPresenceThreshold(
                    status.registration_id, approved_generation, 99, now_ms + 21U),
                BleApplicationStatus::InvalidArgument);
    RL_CHECK_EQ(application.setPresenceThreshold(
                    status.registration_id, approved_generation, 2200, now_ms + 21U),
                BleApplicationStatus::Ok);
    RL_CHECK_EQ(state.registrations[0].threshold_mm, 2200U);

    uint8_t status_query[512] = {};
    size_t status_query_length = 0;
    RL_CHECK(sealStatusQuery(client, fixedValue<RequestId>(112), registration_operation,
                             status.status_generation, status_query,
                             sizeof(status_query), status_query_length));
    RL_CHECK_EQ(application.process(
                    client.board, connection, status_query, status_query_length,
                    now_ms + 22U, response, sizeof(response), response_length),
                BleApplicationStatus::Ok);
    memset(plaintext, 0, sizeof(plaintext));
    RL_CHECK(openApplicationResponse(client, response, response_length,
                                     plaintext, sizeof(plaintext), opened));
    RL_CHECK(parseStatusBody(opened, status));
    RL_CHECK_EQ(status.state, PersistentRegistrationState::Approved);
    RL_CHECK_EQ(status.credential_generation, 1U);
    RL_CHECK_EQ(status.status_generation, state.registrations[0].status_generation);

    // Android chooses any BPRF preamble from 9 through 12. It does not let
    // the app force 9/10. Reject values outside that radio profile.
    for (uint8_t preamble : {uint8_t(8), uint8_t(9), uint8_t(10),
                             uint8_t(11), uint8_t(12), uint8_t(13)}) {
        uint8_t probe[768] = {};
        size_t probe_length = 0;
        RL_CHECK(sealSessionRequest(
            client, fixedValue<RequestId>(200 + preamble),
            state.registrations[0], 0x60 + preamble,
            probe, sizeof(probe), probe_length, preamble));
        const bool supported = preamble >= 9 && preamble <= 12;
        RL_CHECK_EQ(application.process(
            client.board, connection, probe, probe_length, now_ms + 25U,
            response, sizeof(response), response_length),
            supported ? BleApplicationStatus::Ok : BleApplicationStatus::InvalidBody);
        memset(plaintext, 0, sizeof(plaintext));
        RL_CHECK(openApplicationResponse(client, response, response_length,
            plaintext, sizeof(plaintext), opened));
        RL_CHECK_EQ(opened.header.message_type, static_cast<uint16_t>(supported
            ? rangelink::protocol::MessageType::SessionOffer
            : rangelink::protocol::MessageType::Error));
        if (supported) {
            RL_CHECK(application.sessionAt(0) != nullptr);
            RL_CHECK_EQ(application.sessionAt(0)->preamble_index, preamble);
        }
        application.disconnect(client.board);
    }

    ranging_terminator.calls = 0; // The probe offers above have been independently cleared.

    // A response buffer failure must not leave an offer or its P-STS material live.
    uint8_t session_request[768] = {};
    size_t session_request_length = 0;
    RL_CHECK(sealSessionRequest(client, fixedValue<RequestId>(120),
                                state.registrations[0], 0x20,
                                session_request, sizeof(session_request),
                                session_request_length));
    uint8_t deliberately_small_response[32] = {};
    size_t deliberately_small_length = 0;
    RL_CHECK_EQ(application.process(
                    client.board, connection, session_request,
                    session_request_length, 0, deliberately_small_response,
                    sizeof(deliberately_small_response),
                    deliberately_small_length),
                BleApplicationStatus::InvalidArgument);
    RL_CHECK_EQ(deliberately_small_length, 0U);
    RL_CHECK(application.sessionAt(0) == nullptr);
    RL_CHECK_EQ(application.process(
                    client.board, connection, session_request, session_request_length,
                    now_ms + 30U, deliberately_small_response,
                    sizeof(deliberately_small_response), deliberately_small_length),
                BleApplicationStatus::ResourceLimit);
    RL_CHECK(application.sessionAt(0) == nullptr);

    RL_CHECK(sealSessionRequest(client, fixedValue<RequestId>(121),
                                state.registrations[0], 0x40,
                                session_request, sizeof(session_request),
                                session_request_length));
    RL_CHECK_EQ(application.process(
                    client.board, connection, session_request, session_request_length,
                    now_ms + 31U, response, sizeof(response), response_length),
                BleApplicationStatus::Ok);
    memset(plaintext, 0, sizeof(plaintext));
    RL_CHECK(openApplicationResponse(client, response, response_length,
                                     plaintext, sizeof(plaintext), opened));
    RL_CHECK_EQ(opened.header.message_type, static_cast<uint16_t>(
        rangelink::protocol::MessageType::SessionOffer));
    SessionOfferBody offer = {};
    RL_CHECK(parseSessionOffer(opened, offer));
    RL_CHECK(application.sessionAt(0) != nullptr);
    RL_CHECK(!application.sessionAt(0)->accepted);

    // Acceptance is likewise committed only after the encrypted response seals.
    uint8_t accept_request[768] = {};
    size_t accept_request_length = 0;
    RL_CHECK(sealSessionAccept(client, fixedValue<RequestId>(122), offer,
                               now_ms + 32U, accept_request,
                               sizeof(accept_request), accept_request_length));
    RL_CHECK_EQ(application.process(
                    client.board, connection, accept_request, accept_request_length,
                    now_ms + 32U, deliberately_small_response,
                    sizeof(deliberately_small_response), deliberately_small_length),
                BleApplicationStatus::ResourceLimit);
    RL_CHECK(application.sessionAt(0) != nullptr);
    RL_CHECK(!application.sessionAt(0)->accepted);

    RL_CHECK(sealSessionAccept(client, fixedValue<RequestId>(123), offer,
                               now_ms + 33U, accept_request,
                               sizeof(accept_request), accept_request_length));
    RL_CHECK_EQ(application.process(
                    client.board, connection, accept_request, accept_request_length,
                    now_ms + 33U, response, sizeof(response), response_length),
                BleApplicationStatus::Ok);
    memset(plaintext, 0, sizeof(plaintext));
    RL_CHECK(openApplicationResponse(client, response, response_length,
                                     plaintext, sizeof(plaintext), opened));
    RL_CHECK_EQ(opened.header.message_type, static_cast<uint16_t>(
        rangelink::protocol::MessageType::SessionStart));
    RL_CHECK(application.sessionAt(0) != nullptr);
    RL_CHECK(application.sessionAt(0)->accepted);
    RL_CHECK_EQ(application.sessionAt(0)->start_generation, 1U);
    RL_CHECK(!productionRangingSessionAuthorized(
        state.registrations[0], application.sessionAt(0), 0, 0));
    RL_CHECK(productionRangingSessionAuthorized(
        state.registrations[0], application.sessionAt(0), 0, now_ms + 34U));
    RL_CHECK(!application.acknowledgeSessionStarted(0, 2U, now_ms + 34U));
    RL_CHECK(application.acknowledgeSessionStarted(0, 1U, now_ms + 34U));
    RL_CHECK(application.acknowledgeSessionStarted(0, 1U, now_ms + 35U));
    RL_CHECK(!productionRangingSessionAuthorized(
        state.registrations[0], application.sessionAt(0), 0, 0));
    RL_CHECK(productionRangingSessionAuthorized(
        state.registrations[0], application.sessionAt(0), 0,
        now_ms + 40000U));
    const uint64_t channel_expiry_ms =
        application.sessionAt(0)->channel_expires_at_ms;
    RL_CHECK_EQ(channel_expiry_ms,
                now_ms + kBleSecureChannelLifetimeMs);
    RL_CHECK(productionRangingSessionAuthorized(
        state.registrations[0], application.sessionAt(0), 0,
        channel_expiry_ms));
    RL_CHECK(!productionRangingSessionAuthorized(
        state.registrations[0], application.sessionAt(0), 0,
        channel_expiry_ms + 1U));
    application.expire(now_ms + 40000U);
    RL_CHECK(application.sessionAt(0) != nullptr);

    uint8_t stop_request[384] = {};
    size_t stop_request_length = 0;
    RL_CHECK(sealSessionStop(client, fixedValue<RequestId>(124), offer.session_handle,
                             now_ms + 40001U, stop_request, sizeof(stop_request),
                             stop_request_length));
    RL_CHECK_EQ(application.process(
                    client.board, connection, stop_request, stop_request_length,
                    now_ms + 40001U, response, sizeof(response), response_length),
                BleApplicationStatus::Ok);
    memset(plaintext, 0, sizeof(plaintext));
    RL_CHECK(openApplicationResponse(client, response, response_length,
                                     plaintext, sizeof(plaintext), opened));
    RL_CHECK_EQ(opened.header.message_type,
                static_cast<uint16_t>(rangelink::protocol::MessageType::Ack));
    RL_CHECK(application.sessionAt(0) == nullptr);
    RL_CHECK_EQ(ranging_terminator.calls, 1U);
    RL_CHECK_EQ(ranging_terminator.last_record_index, 0U);
    RL_CHECK(ranging_terminator.observed_session_cleared);

    auto establishAnotherSession = [&] (
        uint8_t request_seed,
        uint8_t config_seed,
        uint64_t requested_at_ms,
        SessionOfferBody &next_offer,
        bool acknowledge_start
    ) -> bool {
        size_t sealed_length = 0;
        if (!sealSessionRequest(
                client, fixedValue<RequestId>(request_seed),
                state.registrations[0], config_seed,
                session_request, sizeof(session_request), sealed_length)) {
            return false;
        }
        size_t sealed_response_length = 0;
        if (application.process(
                client.board, connection, session_request, sealed_length,
                requested_at_ms, response, sizeof(response),
                sealed_response_length) != BleApplicationStatus::Ok) {
            return false;
        }
        OpenedRecord next_opened = {};
        memset(plaintext, 0, sizeof(plaintext));
        if (!openApplicationResponse(
                client, response, sealed_response_length, plaintext,
                sizeof(plaintext), next_opened) ||
            next_opened.header.message_type != static_cast<uint16_t>(
                rangelink::protocol::MessageType::SessionOffer) ||
            !parseSessionOffer(next_opened, next_offer)) {
            return false;
        }
        if (!sealSessionAccept(
                client, fixedValue<RequestId>(request_seed + 1U), next_offer,
                requested_at_ms + 1U, accept_request,
                sizeof(accept_request), sealed_length)) {
            return false;
        }
        if (application.process(
                client.board, connection, accept_request, sealed_length,
                requested_at_ms + 1U, response, sizeof(response),
                sealed_response_length) != BleApplicationStatus::Ok) {
            return false;
        }
        memset(plaintext, 0, sizeof(plaintext));
        if (!openApplicationResponse(
                client, response, sealed_response_length, plaintext,
                sizeof(plaintext), next_opened) ||
            next_opened.header.message_type != static_cast<uint16_t>(
                rangelink::protocol::MessageType::SessionStart)) {
            return false;
        }
        if (application.sessionAt(0) == nullptr ||
            !application.sessionAt(0)->accepted) return false;
        if (!acknowledge_start) return true;
        const uint64_t generation =
            application.sessionAt(0)->start_generation;
        return application.acknowledgeSessionStarted(
            0, generation, requested_at_ms + 2U);
    };

    SessionOfferBody failed_stop_offer = {};
    RL_CHECK(establishAnotherSession(
        125, 0x41, now_ms + 40002U, failed_stop_offer, true));
    ranging_terminator.allow = false;
    size_t failed_stop_length = 0;
    RL_CHECK(sealSessionStop(
        client, fixedValue<RequestId>(127),
        failed_stop_offer.session_handle, now_ms + 40004U,
        stop_request, sizeof(stop_request), failed_stop_length));
    RL_CHECK_EQ(application.process(
                    client.board, connection, stop_request,
                    failed_stop_length, now_ms + 40004U,
                    response, sizeof(response), response_length),
                BleApplicationStatus::InvalidState);
    RL_CHECK(application.sessionAt(0) == nullptr);
    RL_CHECK_EQ(ranging_terminator.calls, 2U);
    RL_CHECK(ranging_terminator.observed_session_cleared);
    memset(plaintext, 0, sizeof(plaintext));
    RL_CHECK(openApplicationResponse(
        client, response, response_length, plaintext,
        sizeof(plaintext), opened));
    RL_CHECK_EQ(opened.header.message_type,
                static_cast<uint16_t>(
                    rangelink::protocol::MessageType::Error));
    uint8_t cached_error[2048] = {};
    memcpy(cached_error, response, response_length);
    const size_t cached_error_length = response_length;
    memset(response, 0, sizeof(response));
    response_length = 0;
    RL_CHECK_EQ(application.process(
                    client.board, connection, stop_request,
                    failed_stop_length, now_ms + 40005U,
                    response, sizeof(response), response_length),
                BleApplicationStatus::ExactDuplicate);
    RL_CHECK_EQ(response_length, cached_error_length);
    RL_CHECK(memcmp(response, cached_error, cached_error_length) == 0);
    RL_CHECK_EQ(ranging_terminator.calls, 2U);
    ranging_terminator.allow = true;

    SessionOfferBody expiring_offer = {};
    RL_CHECK(establishAnotherSession(
        128, 0x42, now_ms + 40006U, expiring_offer, true));
    const uint64_t expiring_channel_deadline =
        application.sessionAt(0)->channel_expires_at_ms;
    application.expire(expiring_channel_deadline);
    RL_CHECK(application.sessionAt(0) != nullptr);
    application.expire(expiring_channel_deadline + 1U);
    RL_CHECK(application.sessionAt(0) == nullptr);
    RL_CHECK_EQ(ranging_terminator.calls, 3U);
    RL_CHECK(ranging_terminator.observed_session_cleared);

    SessionOfferBody start_deadline_offer = {};
    RL_CHECK(establishAnotherSession(
        131, 0x43, now_ms + 40009U, start_deadline_offer, false));
    const uint64_t start_deadline_generation =
        application.sessionAt(0)->start_generation;
    const uint64_t start_deadline =
        application.sessionAt(0)->start_deadline_ms;
    RL_CHECK(start_deadline != 0);
    // An untrusted timestamp cannot be used with a stale generation to tear
    // down a different live session.
    RL_CHECK(!application.acknowledgeSessionStarted(
        0, start_deadline_generation + 1U, 0));
    RL_CHECK(application.sessionAt(0) != nullptr);
    RL_CHECK_EQ(ranging_terminator.calls, 3U);
    // Even when the hardware owner reports a timeout, authorization remains
    // locally revoked and no retry can regain the cleared P-STS session.
    ranging_terminator.allow = false;
    RL_CHECK(!application.acknowledgeSessionStarted(
        0, start_deadline_generation, start_deadline + 1U));
    RL_CHECK(application.sessionAt(0) == nullptr);
    RL_CHECK_EQ(ranging_terminator.calls, 4U);
    RL_CHECK(ranging_terminator.observed_session_cleared);
    ranging_terminator.allow = true;

    SessionOfferBody untrusted_ack_offer = {};
    RL_CHECK(establishAnotherSession(
        133, 0x44, now_ms + 40012U, untrusted_ack_offer, false));
    const uint64_t untrusted_ack_generation =
        application.sessionAt(0)->start_generation;
    RL_CHECK(!application.acknowledgeSessionStarted(
        0, untrusted_ack_generation, 0));
    RL_CHECK(application.sessionAt(0) == nullptr);
    RL_CHECK_EQ(ranging_terminator.calls, 5U);
    RL_CHECK(ranging_terminator.observed_session_cleared);

    SessionOfferBody trust_loss_offer = {};
    RL_CHECK(establishAnotherSession(
        135, 0x45, now_ms + 40015U, trust_loss_offer, true));
    application.expire(0);
    RL_CHECK(application.sessionAt(0) == nullptr);
    RL_CHECK_EQ(ranging_terminator.calls, 6U);
    RL_CHECK(ranging_terminator.observed_session_cleared);

    const uint64_t current_generation = state.registrations[0].status_generation;
    RL_CHECK_EQ(application.revokeRegistration(
                    status.registration_id, current_generation,
                    expiring_channel_deadline + 2U),
                BleApplicationStatus::Ok);
    RL_CHECK(state.registrations[0].tombstone);
    RL_CHECK_EQ(state.registrations[0].state, PersistentRegistrationState::Revoked);
    RL_CHECK(fixedBytesAreZero(state.registrations[0].identity_fingerprint));
    RL_CHECK_EQ(application.deleteRegistration(
                    status.registration_id, state.registrations[0].status_generation,
                    expiring_channel_deadline + 3U),
                BleApplicationStatus::Ok);
    RL_CHECK(state.registrations[0].occupied);
    RL_CHECK(state.registrations[0].tombstone);
    RL_CHECK(state.registrations[0].deleted);

    AtomicPersistentStore reader;
    PersistentState reloaded = {};
    RL_CHECK_EQ(reader.load(blobs, reloaded), StateCodecStatus::Ok);
    RL_CHECK(reloaded.registrations[0].tombstone);
    RL_CHECK(reloaded.registrations[0].deleted);
    RL_CHECK_EQ(reloaded.registrations[0].state, PersistentRegistrationState::Revoked);
    clearPersistentState(reloaded);
    return true;
}

bool testBleDeletedRegistrationSlotReuse() {
    RenewalFixture fixture;
    RL_CHECK(fixture.initialize());
    const auto live = fixture.state.registrations[0];
    // Fill every other slot with completed, privacy-scrubbed deletions.
    for (size_t index = 1; index < kPersistentRegistrationCapacity; ++index) {
        auto &record = fixture.state.registrations[index];
        record.occupied = record.tombstone = record.deleted = true;
        record.state = PersistentRegistrationState::Revoked;
        record.device_id = fixedValue<DeviceId>(static_cast<uint8_t>(index + 20));
        record.registration_id = fixedValue<FixedBytes<16>>(static_cast<uint8_t>(index + 40));
        record.status_generation = ++fixture.state.board_revision;
        record.credential_generation = 2; record.policy_revision = 1;
        record.updated_at_ms = fixture.now;
    }
    RL_CHECK_EQ(fixture.store.commit(fixture.blobs, fixture.state), StateCodecStatus::Ok);
    RetirementReceiptStore receipt_store;
    AtomicLanReceiptJournal receipts, unloaded;
    RL_CHECK(initializeRetirementReceipts(receipt_store, receipts, fixture.state.board_epoch));
    size_t reclaimed = 99;
    const auto revision = fixture.state.board_revision;
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, false, fixture.now, reclaimed),
        BleApplicationStatus::Forbidden);
    RL_CHECK_EQ(reclaimed, 0U);
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(unloaded, true, fixture.now, reclaimed),
        BleApplicationStatus::Forbidden);
    fixture.access.closeWindow();
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::Forbidden);
    RL_CHECK(fixture.access.openWindow());
    fixture.blobs.fail_writes = true;
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::PersistenceFailure);
    RL_CHECK_EQ(fixture.state.board_revision, revision);
    for (const auto &record : fixture.state.registrations) RL_CHECK(record.occupied);
    fixture.blobs.fail_writes = false;
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::Ok);
    RL_CHECK_EQ(reclaimed, 7U);
    RL_CHECK(memcmp(&live, &fixture.state.registrations[0], sizeof(live)) == 0);
    RL_CHECK(productionRangingSessionAuthorized(live, fixture.application.sessionAt(0), 0, fixture.now));
    RL_CHECK_EQ(fixture.state.board_revision, revision + 1);
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::Ok);
    RL_CHECK_EQ(reclaimed, 0U);
    RL_CHECK_EQ(fixture.state.board_revision, revision + 1);

    RL_CHECK_EQ(fixture.application.revokeRegistration(live.registration_id,
        live.status_generation, ++fixture.now), BleApplicationStatus::Ok);
    // Revocation alone is not sufficient authority to forget a registration.
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::Ok);
    RL_CHECK_EQ(reclaimed, 0U);
    RL_CHECK_EQ(fixture.application.deleteRegistration(live.registration_id,
        fixture.state.registrations[0].status_generation, ++fixture.now), BleApplicationStatus::Ok);
    LanReceiptIntent pending = {};
    pending.operation_kind = LanReceiptOperationKind::RegistrationDecision;
    pending.operation_id = fixedValue<RequestId>(77); memset(pending.operation_hash, 0x67, 32);
    RL_CHECK_EQ(receipts.witness(receipt_store, pending), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::Forbidden);
    RL_CHECK_EQ(receipts.markApplying(receipt_store, pending), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::Forbidden);
    LanReceiptAppliedResult applied = {};
    applied.valid = true; applied.resulting_state = PersistentRegistrationState::Revoked;
    applied.resulting_deleted = true;
    applied.status_generation = fixture.state.registrations[0].status_generation;
    applied.credential_generation = fixture.state.registrations[0].credential_generation;
    applied.board_revision = fixture.state.board_revision;
    applied.policy_revision = fixture.state.registrations[0].policy_revision;
    RL_CHECK_EQ(receipts.markApplied(receipt_store, pending, applied), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::Forbidden);
    LanReceiptResolution resolution = {}; uint64_t generation = 0;
    RL_CHECK_EQ(receipts.prepareResolutions(receipt_store, fixture.state.board_epoch, 0,
        &pending, 1, &resolution, 1, generation), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(receipts.prepareResolutions(receipt_store, fixture.state.board_epoch, generation,
        nullptr, 0, nullptr, 0, generation), LanReceiptJournalStatus::Ok);
    RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
        BleApplicationStatus::Ok);
    RL_CHECK_EQ(reclaimed, 1U);
    RL_CHECK_EQ(fixture.application.revokeRegistration(live.registration_id,
        live.status_generation, fixture.now), BleApplicationStatus::NotFound);
    PersistentState reloaded = {}; AtomicPersistentStore loader;
    RL_CHECK_EQ(loader.load(fixture.blobs, reloaded), StateCodecStatus::Ok);
    RL_CHECK(!reloaded.registrations[0].occupied);
    RL_CHECK_EQ(reloaded.request_results[0].state, PersistentRegistrationState::Revoked);
    clearPersistentState(reloaded);
    RL_CHECK(sealStatusQuery(fixture.client, fixture.id(), live.active_request_id,
        0, fixture.request, sizeof(fixture.request), fixture.request_length));
    RL_CHECK(fixture.deliver(fixture.client, fixture.connection));
    StatusBody old_status = {}; RL_CHECK(parseStatusBody(fixture.opened, old_status));
    RL_CHECK_EQ(old_status.state, PersistentRegistrationState::Revoked);
    RL_CHECK(fixedBytesEqual(old_status.registration_id, live.registration_id));
    RL_CHECK(sealRegistrationRequest(fixture.client, fixture.id(), live.active_request_id,
        live.updated_at_ms - 1, fixture.request, sizeof(fixture.request), fixture.request_length));
    RL_CHECK(fixture.deliver(fixture.client, fixture.connection));
    RL_CHECK(parseStatusBody(fixture.opened, old_status));
    RL_CHECK_EQ(old_status.state, PersistentRegistrationState::Revoked);
    RL_CHECK(!fixture.state.registrations[0].occupied);
    // Reuse the actual secure registration path repeatedly past both the
    // eight registration slots and the sixteen cached request snapshots.
    for (unsigned cycle = 0; cycle < 24; ++cycle) {
        SecureClientFixture identity, peer;
        identity.device_id = fixedValue<DeviceId>(static_cast<uint8_t>(cycle + 100));
        RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(identity.client_identity_private,
            identity.client_identity_public), CryptoStatus::Ok);
        RL_CHECK(peer.establish(fixture.state.provisioning, ++fixture.now, &identity));
        BleApplicationConnectionState scope;
        fixture.selected_client = &peer; fixture.selected_connection = &scope;
        uint8_t unlock_body[64] = {}; const uint8_t password_key[32] = {0x71};
        CborWriter unlock(unlock_body, sizeof(unlock_body));
        unlock.writeMapHeader(1); unlock.writeUnsigned(0); unlock.writeBytes(password_key, 32);
        RL_CHECK(fixture.exchange(static_cast<uint16_t>(rangelink::protocol::MessageType::RegistrationUnlock),
            unlock_body, unlock.size()));
        RL_CHECK(sealRegistrationRequest(peer, fixture.id(), fixture.id(), fixture.now,
            fixture.request, sizeof(fixture.request), fixture.request_length));
        RL_CHECK(fixture.deliver(peer, scope));
        StatusBody status = {}; RL_CHECK(parseStatusBody(fixture.opened, status));
        RL_CHECK_EQ(status.state, PersistentRegistrationState::Approved);
        RL_CHECK(!fixedBytesEqual(status.registration_id, live.registration_id));
        RL_CHECK_EQ(fixture.application.revokeRegistration(status.registration_id,
            status.status_generation, ++fixture.now), BleApplicationStatus::Ok);
        RL_CHECK_EQ(fixture.application.deleteRegistration(status.registration_id,
            fixture.state.registrations[0].status_generation, ++fixture.now), BleApplicationStatus::Ok);
        RL_CHECK_EQ(fixture.application.reclaimDeletedRegistrations(receipts, true, fixture.now, reclaimed),
            BleApplicationStatus::Ok);
        RL_CHECK_EQ(reclaimed, 1U);
        fixture.selected_client = nullptr; fixture.selected_connection = nullptr;
    }
    return true;
}

bool testBleApplicationDeleteAndCommitRecovery() {
    MemoryBlobStore blobs;
    AtomicPersistentStore atomic_store;
    PersistentState state = {};
    initializeEmptyState(state, 404);
    state.board_revision = 8;
    PersistentRegistration &record = state.registrations[0];
    memset(&record, 0, sizeof(record));
    record.occupied = true;
    record.state = PersistentRegistrationState::Pending;
    record.device_id = fixedValue<DeviceId>(9);
    record.active_request_id = fixedValue<RequestId>(17);
    record.registration_id = fixedValue<FixedBytes<16>>(33);
    record.identity_fingerprint = fixedValue<PublicKeyFingerprint>(49);
    record.identity_public_key[0] = 0x04;
    memset(record.identity_public_key + 1, 0xA1,
           sizeof(record.identity_public_key) - 1U);
    record.alias = validAlias("Disposable phone");
    record.status_generation = 8;
    record.policy_revision = 1;
    record.threshold_mm = 1800;
    memset(record.capability_digest, 0xC3, sizeof(record.capability_digest));
    record.updated_at_ms = 100000;
    record.pending_expires_at_ms = 200000;
    PersistentRequestResult &snapshot = state.request_results[0];
    memset(&snapshot, 0, sizeof(snapshot));
    snapshot.occupied = true;
    snapshot.request_id = record.active_request_id;
    memset(snapshot.body_hash, 0xB4, sizeof(snapshot.body_hash));
    snapshot.result_code = 1;
    snapshot.result_generation = 8;
    snapshot.record_index = 0;
    snapshot.device_id = record.device_id;
    snapshot.registration_id = record.registration_id;
    snapshot.state = record.state;
    snapshot.status_generation = record.status_generation;
    snapshot.updated_at_ms = record.updated_at_ms;
    snapshot.expires_at_ms = record.pending_expires_at_ms;
    RL_CHECK_EQ(atomic_store.commit(blobs, state), StateCodecStatus::Ok);
    BoardBleApplication application;
    RecordingRangingTerminator ranging_terminator;
    ranging_terminator.application = &application;
    RL_CHECK(application.begin(
        state, atomic_store, blobs, ranging_terminator));

    blobs.fail_writes = true;
    RL_CHECK_EQ(application.applyRegistrationDecision(
                    record.registration_id, record.status_generation,
                    rangelink::production::RegistrationDecision::Reject, 110000),
                BleApplicationStatus::PersistenceFailure);
    RL_CHECK_EQ(state.registrations[0].state, PersistentRegistrationState::Pending);
    RL_CHECK_EQ(state.board_revision, 8U);
    blobs.fail_writes = false;
    const FixedBytes<16> registration_id = state.registrations[0].registration_id;
    RL_CHECK_EQ(application.applyRegistrationDecision(
                    registration_id, state.registrations[0].status_generation,
                    rangelink::production::RegistrationDecision::Reject, 120000),
                BleApplicationStatus::Ok);
    RL_CHECK_EQ(state.registrations[0].state, PersistentRegistrationState::Rejected);
    const uint64_t rejected_generation = state.registrations[0].status_generation;
    const uint64_t delete_revision = state.board_revision + 1U;
    RL_CHECK_EQ(application.deleteRegistration(
                    registration_id, rejected_generation, 130000),
                BleApplicationStatus::Ok);
    RL_CHECK(state.registrations[0].occupied);
    RL_CHECK(state.registrations[0].tombstone);
    RL_CHECK(state.registrations[0].deleted);
    RL_CHECK_EQ(state.registrations[0].state,
                PersistentRegistrationState::Revoked);
    RL_CHECK(fixedBytesEqual(state.registrations[0].registration_id,
                             registration_id));
    RL_CHECK_EQ(state.board_revision, delete_revision);
    RL_CHECK(state.request_results[0].occupied);
    RL_CHECK_EQ(state.request_results[0].state, PersistentRegistrationState::Revoked);
    RL_CHECK(state.request_results[0].credential_generation > 0);
    RL_CHECK(fixedBytesEqual(state.request_results[0].registration_id, registration_id));
    return true;
}

bool testProductionRangingAuthorizationMatrix() {
    constexpr uint64_t now_ms = UINT64_C(1700000000000);
    PersistentRegistration registration = {};
    registration.occupied = true;
    registration.state = PersistentRegistrationState::Approved;
    registration.device_id = fixedValue<DeviceId>(10);
    registration.registration_id = fixedValue<FixedBytes<16>>(20);
    registration.credential_generation = 7;

    ProductionBleSession session = {};
    session.occupied = true;
    session.accepted = true;
    session.record_index = 0;
    session.device_id = registration.device_id;
    session.registration_id = registration.registration_id;
    session.credential_generation = registration.credential_generation;
    session.start_generation = 3;
    session.start_deadline_ms = now_ms + 100;
    session.channel_expires_at_ms = now_ms + 200;
    memset(session.psts.authentication_key, 0xA5,
           sizeof(session.psts.authentication_key));
    memset(session.psts.sts_v, 0x5A, sizeof(session.psts.sts_v));

    RL_CHECK(productionRangingSessionAuthorized(
        registration, &session, 0, now_ms));
    RL_CHECK(productionRangingSessionAuthorized(
        registration, &session, 0, session.start_deadline_ms));

    enum class Mutation : uint8_t {
        EpochZero,
        NullSession,
        SessionUnoccupied,
        SessionUnaccepted,
        Tombstone,
        Deleted,
        NonApproved,
        RegistrationCredentialZero,
        CredentialMismatch,
        RecordIndexMismatch,
        RecordIndexOutOfBounds,
        DeviceMismatch,
        RegistrationMismatch,
        StartGenerationZero,
        AuthenticationKeyZero,
        StsVZero,
        StartDeadlineExpired,
        ChannelExpiryZero,
        ChannelExpired,
    };
    const Mutation cases[] = {
        Mutation::EpochZero,
        Mutation::NullSession,
        Mutation::SessionUnoccupied,
        Mutation::SessionUnaccepted,
        Mutation::Tombstone,
        Mutation::Deleted,
        Mutation::NonApproved,
        Mutation::RegistrationCredentialZero,
        Mutation::CredentialMismatch,
        Mutation::RecordIndexMismatch,
        Mutation::RecordIndexOutOfBounds,
        Mutation::DeviceMismatch,
        Mutation::RegistrationMismatch,
        Mutation::StartGenerationZero,
        Mutation::AuthenticationKeyZero,
        Mutation::StsVZero,
        Mutation::StartDeadlineExpired,
        Mutation::ChannelExpiryZero,
        Mutation::ChannelExpired,
    };
    for (Mutation mutation : cases) {
        PersistentRegistration candidate_registration = registration;
        ProductionBleSession candidate_session = session;
        const ProductionBleSession *session_pointer = &candidate_session;
        size_t expected_index = 0;
        uint64_t candidate_now = now_ms;
        switch (mutation) {
            case Mutation::EpochZero: candidate_now = 0; break;
            case Mutation::NullSession: session_pointer = nullptr; break;
            case Mutation::SessionUnoccupied:
                candidate_session.occupied = false;
                break;
            case Mutation::SessionUnaccepted:
                candidate_session.accepted = false;
                break;
            case Mutation::Tombstone:
                candidate_registration.tombstone = true;
                break;
            case Mutation::Deleted:
                candidate_registration.deleted = true;
                break;
            case Mutation::NonApproved:
                candidate_registration.state =
                    PersistentRegistrationState::Pending;
                break;
            case Mutation::RegistrationCredentialZero:
                candidate_registration.credential_generation = 0;
                break;
            case Mutation::CredentialMismatch:
                ++candidate_session.credential_generation;
                break;
            case Mutation::RecordIndexMismatch:
                candidate_session.record_index = 1;
                break;
            case Mutation::RecordIndexOutOfBounds:
                expected_index = kPersistentRegistrationCapacity;
                break;
            case Mutation::DeviceMismatch:
                candidate_session.device_id = fixedValue<DeviceId>(11);
                break;
            case Mutation::RegistrationMismatch:
                candidate_session.registration_id =
                    fixedValue<FixedBytes<16>>(21);
                break;
            case Mutation::StartGenerationZero:
                candidate_session.start_generation = 0;
                break;
            case Mutation::AuthenticationKeyZero:
                memset(candidate_session.psts.authentication_key, 0,
                       sizeof(candidate_session.psts.authentication_key));
                break;
            case Mutation::StsVZero:
                memset(candidate_session.psts.sts_v, 0,
                       sizeof(candidate_session.psts.sts_v));
                break;
            case Mutation::StartDeadlineExpired:
                candidate_now = candidate_session.start_deadline_ms + 1U;
                break;
            case Mutation::ChannelExpiryZero:
                candidate_session.channel_expires_at_ms = 0;
                break;
            case Mutation::ChannelExpired:
                candidate_session.start_deadline_ms = 0;
                candidate_now = candidate_session.channel_expires_at_ms + 1U;
                break;
        }
        RL_CHECK(!productionRangingSessionAuthorized(
            candidate_registration, session_pointer, expected_index,
            candidate_now));
    }

    session.start_deadline_ms = 0;
    RL_CHECK(productionRangingSessionAuthorized(
        registration, &session, 0, session.channel_expires_at_ms));
    RL_CHECK(!productionRangingSessionAuthorized(
        registration, &session, 0, session.channel_expires_at_ms + 1U));
    CryptoProvider::secureZero(&session, sizeof(session));
    return true;
}
