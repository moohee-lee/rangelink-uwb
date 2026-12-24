#include "test_support.h"

#include <string.h>

#include "protocol_contract.hpp"
#include "rangelink_production/ble_handshake.h"
#include "rangelink_production/byte_order.h"
#include "rangelink_production/cbor.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/secure_channel.h"
#include "rangelink_production/wire.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

void writeClientCapabilities(CborWriter &writer, bool uwb, bool provisioned_sts) {
    writer.writeMapHeader(8);
    writer.writeUnsigned(0); writer.writeBoolean(uwb);
    writer.writeUnsigned(1); writer.writeBoolean(provisioned_sts);
    writer.writeUnsigned(2); writer.writeArrayHeader(uwb ? 2 : 0);
    if (uwb) { writer.writeUnsigned(2); writer.writeUnsigned(8); }
    writer.writeUnsigned(3); writer.writeArrayHeader(uwb ? 1 : 0);
    if (uwb) writer.writeUnsigned(4);
    writer.writeUnsigned(4); writer.writeArrayHeader(uwb ? 2 : 0);
    if (uwb) { writer.writeUnsigned(5); writer.writeUnsigned(9); }
    // Empty is intentional: AndroidX selects the preamble only after opening a UWB scope.
    writer.writeUnsigned(5); writer.writeArrayHeader(0);
    writer.writeUnsigned(6); writer.writeArrayHeader(uwb ? 1 : 0);
    if (uwb) writer.writeUnsigned(2);
    writer.writeUnsigned(7); writer.writeBoolean(uwb);
}

bool recordWithBody(
    RecordHeader header,
    const uint8_t *body,
    size_t body_length,
    uint8_t *output,
    size_t &length
) {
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

} // namespace

bool testBleV2HandshakeTranscriptAndRetry() {
    uint8_t handshake_plaintext[kBleHandshakeRecordBytes] = {};
    uint8_t handshake_scratch[kBleHandshakeRecordBytes] = {};
    const BleHandshakeWorkspace workspace = {handshake_plaintext, sizeof(handshake_plaintext), handshake_scratch, sizeof(handshake_scratch)};
    PersistentProvisioning provisioning = {};
    provisioning.board_identity_provisioned = true;
    provisioning.board_id = fixedValue<FixedBytes<16>>(5);
    RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(
                    provisioning.board_identity_private_key,
                    provisioning.board_identity_public_key), CryptoStatus::Ok);
    const ByteSpan board_public = {provisioning.board_identity_public_key, 65};
    RL_CHECK_EQ(CryptoProvider::sha256(&board_public, 1,
                                      provisioning.board_identity_fingerprint),
                CryptoStatus::Ok);

    uint8_t client_identity_private[32] = {};
    uint8_t client_identity_public[65] = {};
    uint8_t client_ephemeral_private[32] = {};
    uint8_t client_ephemeral_public[65] = {};
    RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(client_identity_private,
                                                    client_identity_public), CryptoStatus::Ok);
    RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(client_ephemeral_private,
                                                    client_ephemeral_public), CryptoStatus::Ok);
    uint8_t client_nonce[32] = {};
    for (size_t index = 0; index < sizeof(client_nonce); ++index) {
        client_nonce[index] = static_cast<uint8_t>(index + 1U);
    }
    const DeviceId device_id = fixedValue<DeviceId>(31);
    uint8_t client_hello[2048] = {};
    size_t client_hello_length = 0;
    const auto build_client_hello = [&](bool uwb, bool provisioned_sts, uint8_t request_seed,
                                        uint8_t *output, size_t &output_length) {
        uint8_t hello_body[1024] = {};
        CborWriter hello_writer(hello_body, sizeof(hello_body));
        hello_writer.writeMapHeader(7);
        hello_writer.writeUnsigned(0); hello_writer.writeArrayHeader(1);
        hello_writer.writeArrayHeader(2);
        hello_writer.writeUnsigned(2); hello_writer.writeUnsigned(0);
        hello_writer.writeUnsigned(1); hello_writer.writeBytes(client_nonce, 32);
        hello_writer.writeUnsigned(2); hello_writer.writeBytes(device_id.bytes, 16);
        hello_writer.writeUnsigned(3); hello_writer.writeBytes(client_identity_public, 65);
        hello_writer.writeUnsigned(4); hello_writer.writeBytes(client_ephemeral_public, 65);
        hello_writer.writeUnsigned(5);
        writeClientCapabilities(hello_writer, uwb, provisioned_sts);
        hello_writer.writeUnsigned(6);
        hello_writer.writeBytes(provisioning.board_identity_fingerprint, 32);
        if (!hello_writer.ok()) return false;
        RecordHeader hello_header = {};
        hello_header.major = 2;
        hello_header.minor = 0;
        hello_header.message_type =
            static_cast<uint16_t>(rangelink::protocol::MessageType::ClientHello);
        hello_header.request_id = fixedValue<RequestId>(request_seed);
        return recordWithBody(hello_header, hello_body, hello_writer.size(),
                              output, output_length);
    };
    RL_CHECK(build_client_hello(true, true, 71, client_hello, client_hello_length));

    uint8_t unsupported_hello[2048] = {};
    size_t unsupported_hello_length = 0;
    RL_CHECK(build_client_hello(false, false, 72, unsupported_hello,
                                unsupported_hello_length));
    BoardBleHandshake unsupported_board;
    uint8_t unsupported_server_hello[4096] = {};
    size_t unsupported_server_hello_length = 0;
    RL_CHECK_EQ(unsupported_board.acceptClientHello(
                    unsupported_hello, unsupported_hello_length, provisioning, 1000,
                    unsupported_server_hello, sizeof(unsupported_server_hello),
                    unsupported_server_hello_length, workspace), BleHandshakeStatus::Ok);
    BoardBleHandshake unsynchronized_clock_board;
    size_t unsynchronized_server_length = 0;
    RL_CHECK_EQ(unsynchronized_clock_board.acceptClientHello(
                    unsupported_hello, unsupported_hello_length, provisioning, 0,
                    unsupported_server_hello, sizeof(unsupported_server_hello),
                    unsynchronized_server_length, workspace), BleHandshakeStatus::Expired);

    uint8_t inconsistent_hello[2048] = {};
    size_t inconsistent_hello_length = 0;
    RL_CHECK(build_client_hello(false, true, 73, inconsistent_hello,
                                inconsistent_hello_length));
    BoardBleHandshake inconsistent_board;
    size_t inconsistent_server_length = 0;
    RL_CHECK_EQ(inconsistent_board.acceptClientHello(
                    inconsistent_hello, inconsistent_hello_length, provisioning, 1000,
                    unsupported_server_hello, sizeof(unsupported_server_hello),
                    inconsistent_server_length, workspace), BleHandshakeStatus::InvalidBody);

    BoardBleHandshake board;
    uint8_t server_hello[4096] = {};
    size_t server_hello_length = 0;
    const BleHandshakeWorkspace aliased_workspace = {
        server_hello, sizeof(server_hello), handshake_scratch, sizeof(handshake_scratch)};
    RL_CHECK_EQ(board.acceptClientHello(client_hello, client_hello_length,
                                        provisioning, 1000, server_hello,
                                        sizeof(server_hello), server_hello_length,
                                        aliased_workspace), BleHandshakeStatus::InvalidArgument);
    RL_CHECK_EQ(board.state(), BleHandshakeState::Idle);
    memset(handshake_plaintext, 0xa5, sizeof(handshake_plaintext));
    memset(handshake_scratch, 0x5a, sizeof(handshake_scratch));
    RL_CHECK_EQ(board.acceptClientHello(client_hello, client_hello_length,
                                        provisioning, 1000, server_hello,
                                        sizeof(server_hello), server_hello_length, workspace),
                BleHandshakeStatus::Ok);
    for (size_t index = 0; index < kBleHandshakeRecordBytes; ++index) {
        RL_CHECK_EQ(handshake_plaintext[index], 0);
        RL_CHECK_EQ(handshake_scratch[index], 0);
    }
    RL_CHECK_EQ(board.state(), BleHandshakeState::AwaitingClientFinish);
    RecordHeader parsed_server = {};
    size_t expected = 0;
    RL_CHECK_EQ(parseRecordHeader(server_hello, server_hello_length,
                                  parsed_server, expected), WireStatus::Ok);
    CborReader server_reader(server_hello + rangelink::protocol::kRecordHeaderBytes,
                             parsed_server.body_length);
    size_t server_fields = 0;
    uint64_t key = 0;
    size_t pair_count = 0;
    uint64_t ignored = 0;
    uint8_t server_nonce[32] = {};
    uint8_t server_ephemeral_public[65] = {};
    uint8_t connection_bytes[4] = {};
    uint8_t client_hello_hash_field[32] = {};
    RL_CHECK_EQ(server_reader.readMapHeader(server_fields), CborStatus::Ok);
    RL_CHECK_EQ(server_fields, 10U);
    RL_CHECK_EQ(server_reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, 0U);
    RL_CHECK_EQ(server_reader.readArrayHeader(pair_count), CborStatus::Ok);
    RL_CHECK_EQ(server_reader.readUnsigned(ignored), CborStatus::Ok);
    RL_CHECK_EQ(server_reader.readUnsigned(ignored), CborStatus::Ok);
    RL_CHECK_EQ(server_reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, 1U);
    RL_CHECK(readBytesExact(server_reader, server_nonce, 32));
    for (uint64_t expected_key = 2; expected_key <= 4; ++expected_key) {
        RL_CHECK_EQ(server_reader.readUnsigned(key), CborStatus::Ok);
        RL_CHECK_EQ(key, expected_key);
        RL_CHECK_EQ(server_reader.skip(), CborStatus::Ok);
    }
    RL_CHECK_EQ(server_reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, 5U);
    RL_CHECK(readBytesExact(server_reader, server_ephemeral_public, 65));
    RL_CHECK_EQ(server_reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, 6U);
    RL_CHECK_EQ(server_reader.skip(), CborStatus::Ok);
    RL_CHECK_EQ(server_reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, 7U);
    RL_CHECK(readBytesExact(server_reader, connection_bytes, 4));
    RL_CHECK_EQ(server_reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, 8U);
    RL_CHECK(readBytesExact(server_reader, client_hello_hash_field, 32));
    RL_CHECK_EQ(server_reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, 9U);
    RL_CHECK_EQ(server_reader.skip(), CborStatus::Ok);
    RL_CHECK(server_reader.finished());

    const ByteSpan hello_parts[] = {
        {client_hello, client_hello_length},
        {server_hello, server_hello_length},
    };
    uint8_t hello_hash[32] = {};
    RL_CHECK_EQ(hashDomainSeparated(rangelink::protocol::kHelloTranscriptHashDomain,
                                   hello_parts, 2, hello_hash), CryptoStatus::Ok);
    uint8_t shared_secret[32] = {};
    RL_CHECK_EQ(CryptoProvider::p256Ecdh(client_ephemeral_private,
                                        server_ephemeral_public, shared_secret), CryptoStatus::Ok);
    HandshakeInputs inputs = {};
    memcpy(inputs.client_nonce, client_nonce, 32);
    memcpy(inputs.server_nonce, server_nonce, 32);
    inputs.connection_id = readBe32(connection_bytes);
    memcpy(inputs.hello_transcript_hash, hello_hash, 32);
    memcpy(inputs.ecdh_shared_secret, shared_secret, 32);
    ChannelSecrets secrets = {};
    RL_CHECK_EQ(deriveChannelSecrets(inputs, secrets), CryptoStatus::Ok);

    uint8_t client_fingerprint[32] = {};
    const ByteSpan client_public = {client_identity_public, 65};
    RL_CHECK_EQ(CryptoProvider::sha256(&client_public, 1, client_fingerprint), CryptoStatus::Ok);
    uint8_t finish_tbs_body[256] = {};
    CborWriter finish_tbs_writer(finish_tbs_body, sizeof(finish_tbs_body));
    finish_tbs_writer.writeMapHeader(2);
    finish_tbs_writer.writeUnsigned(0); finish_tbs_writer.writeBytes(hello_hash, 32);
    finish_tbs_writer.writeUnsigned(2); finish_tbs_writer.writeBytes(client_fingerprint, 32);
    uint8_t finish_tbs_record[512] = {};
    RecordHeader finish_header = {};
    finish_header.major = 2;
    finish_header.minor = 0;
    finish_header.message_type = static_cast<uint16_t>(rangelink::protocol::MessageType::ClientFinish);
    finish_header.flags = static_cast<uint16_t>(rangelink::protocol::RecordFlag::Encrypted);
    // client_finish remains part of the original handshake exchange and must
    // reuse the client_hello transport request ID exactly.
    finish_header.request_id = fixedValue<RequestId>(71);
    finish_header.sequence = 1;
    size_t finish_tbs_length = 0;
    RL_CHECK(recordWithBody(finish_header, finish_tbs_body, finish_tbs_writer.size(),
                            finish_tbs_record, finish_tbs_length));
    const ByteSpan finish_signature_parts[] = {
        {hello_hash, 32},
        {secrets.secure_channel_id, 16},
        {finish_tbs_record, finish_tbs_length},
    };
    uint8_t finish_signature[64] = {};
    RL_CHECK_EQ(signDomainSeparated(client_identity_private,
                                    rangelink::protocol::kClientFinishSignatureDomain,
                                    finish_signature_parts, 3, finish_signature), CryptoStatus::Ok);
    uint8_t finish_body[256] = {};
    CborWriter finish_writer(finish_body, sizeof(finish_body));
    finish_writer.writeMapHeader(3);
    finish_writer.writeUnsigned(0); finish_writer.writeBytes(hello_hash, 32);
    finish_writer.writeUnsigned(1); finish_writer.writeBytes(finish_signature, 64);
    finish_writer.writeUnsigned(2); finish_writer.writeBytes(client_fingerprint, 32);
    finish_header.body_length = static_cast<uint32_t>(finish_writer.size());
    uint8_t client_finish[512] = {};
    RL_CHECK_EQ(encodeRecordHeader(finish_header, client_finish), WireStatus::Ok);
    uint8_t nonce[12] = {};
    writeBe32(nonce, secrets.connection_id);
    writeBe64(nonce + 4, 1);
    uint8_t *ciphertext = client_finish + rangelink::protocol::kRecordHeaderBytes;
    uint8_t *tag = ciphertext + finish_writer.size();
    RL_CHECK_EQ(CryptoProvider::aes256GcmEncrypt(
                    secrets.client_to_server_key, nonce, client_finish,
                    rangelink::protocol::kRecordHeaderBytes, finish_body,
                    finish_writer.size(), ciphertext, tag), CryptoStatus::Ok);
    const size_t client_finish_length = rangelink::protocol::kRecordHeaderBytes +
        finish_writer.size() + rangelink::protocol::kAeadTagBytes;
    uint8_t server_finish[1024] = {};
    size_t server_finish_length = 0;
    RL_CHECK_EQ(board.acceptClientFinish(client_finish, client_finish_length, 1001,
                                         server_finish, sizeof(server_finish),
                                         server_finish_length, workspace), BleHandshakeStatus::Ok);
    RL_CHECK(board.established(1001));
    for (size_t index = 0; index < kBleHandshakeRecordBytes; ++index) {
        RL_CHECK_EQ(handshake_plaintext[index], 0);
        RL_CHECK_EQ(handshake_scratch[index], 0);
    }
    RL_CHECK(memcmp(board.clientDeviceId().bytes, device_id.bytes, 16) == 0);
    uint8_t zero[32] = {};
    RL_CHECK(memcmp(board.secureChannelBinding(), zero, 32) != 0);

    RecordHeader parsed_finish = {};
    RL_CHECK_EQ(parseRecordHeader(server_finish, server_finish_length,
                                  parsed_finish, expected), WireStatus::Ok);
    RL_CHECK_EQ(parsed_finish.sequence, 1U);
    uint8_t server_finish_plain[512] = {};
    RL_CHECK_EQ(CryptoProvider::aes256GcmDecrypt(
                    secrets.server_to_client_key, nonce, server_finish,
                    rangelink::protocol::kRecordHeaderBytes,
                    server_finish + rangelink::protocol::kRecordHeaderBytes,
                    parsed_finish.body_length,
                    server_finish + rangelink::protocol::kRecordHeaderBytes +
                        parsed_finish.body_length,
                    server_finish_plain), CryptoStatus::Ok);
    uint8_t client_plain[512] = {};
    finish_header.body_length = static_cast<uint32_t>(finish_writer.size());
    RL_CHECK_EQ(encodeRecordHeader(finish_header, client_plain), WireStatus::Ok);
    memcpy(client_plain + rangelink::protocol::kRecordHeaderBytes,
           finish_body, finish_writer.size());
    const ByteSpan finish_hash_parts[] = {
        {hello_hash, sizeof(hello_hash)},
        {client_plain, rangelink::protocol::kRecordHeaderBytes + finish_writer.size()},
    };
    uint8_t expected_finish_hash[32] = {};
    RL_CHECK_EQ(hashDomainSeparated(
                    rangelink::protocol::kClientFinishTranscriptHashDomain,
                    finish_hash_parts, 2, expected_finish_hash), CryptoStatus::Ok);
    CborReader finish_reader(server_finish_plain, parsed_finish.body_length);
    size_t finish_fields = 0;
    RL_CHECK_EQ(finish_reader.readMapHeader(finish_fields), CborStatus::Ok);
    RL_CHECK_EQ(finish_fields, 4U);
    RL_CHECK_EQ(finish_reader.readUnsigned(key), CborStatus::Ok);
    RL_CHECK_EQ(key, 0U);
    uint8_t received_finish_hash[32] = {};
    RL_CHECK(readBytesExact(finish_reader, received_finish_hash, 32));
    RL_CHECK(memcmp(received_finish_hash, expected_finish_hash, 32) == 0);

    uint8_t duplicate_response[1024] = {};
    size_t duplicate_length = 0;
    RL_CHECK_EQ(board.acceptClientFinish(client_finish, client_finish_length, 1002,
                                         duplicate_response, sizeof(duplicate_response),
                                         duplicate_length, workspace),
                BleHandshakeStatus::ExactDuplicate);
    RL_CHECK_EQ(duplicate_length, server_finish_length);
    RL_CHECK(memcmp(duplicate_response, server_finish, server_finish_length) == 0);

    // A fresh application connection can reuse its BLE transport, but it
    // must never reuse the retired channel's authority or finish proof.
    board.reset();
    RL_CHECK(!board.established(1003));
    RL_CHECK(!board.secureChannel().ready());
    RL_CHECK(memcmp(board.secureChannelBinding(), zero, sizeof(zero)) == 0);
    uint8_t renewed_server_hello[4096] = {};
    size_t renewed_server_length = 0;
    RL_CHECK_EQ(board.acceptClientHello(
                    client_hello, client_hello_length, provisioning, 1003,
                    renewed_server_hello, sizeof(renewed_server_hello),
                    renewed_server_length, workspace), BleHandshakeStatus::Ok);
    RL_CHECK_EQ(board.state(), BleHandshakeState::AwaitingClientFinish);
    RL_CHECK(!board.established(1003));
    RL_CHECK(renewed_server_length != server_hello_length ||
             memcmp(renewed_server_hello, server_hello, server_hello_length) != 0);
    const BleHandshakeStatus old_finish = board.acceptClientFinish(
        client_finish, client_finish_length, 1004, duplicate_response,
        sizeof(duplicate_response), duplicate_length, workspace);
    RL_CHECK(old_finish != BleHandshakeStatus::Ok &&
             old_finish != BleHandshakeStatus::ExactDuplicate);
    RL_CHECK(!board.established(1004));
    RL_CHECK(!board.secureChannel().ready());

    CryptoProvider::secureZero(client_identity_private, sizeof(client_identity_private));
    CryptoProvider::secureZero(client_ephemeral_private, sizeof(client_ephemeral_private));
    CryptoProvider::secureZero(provisioning.board_identity_private_key,
                               sizeof(provisioning.board_identity_private_key));
    CryptoProvider::secureZero(&secrets, sizeof(secrets));
    return true;
}
