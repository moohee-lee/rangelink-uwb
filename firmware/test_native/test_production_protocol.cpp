#include "test_support.h"

#include <string.h>

#include "protocol_contract.hpp"
#include "rangelink_production/byte_order.h"
#include "rangelink_production/cbor.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/psts_crypto.h"
#include "rangelink_production/secure_channel.h"
#include "rangelink_production/wire.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

uint8_t hexNibble(char value) {
    if (value >= '0' && value <= '9') return static_cast<uint8_t>(value - '0');
    if (value >= 'a' && value <= 'f') return static_cast<uint8_t>(value - 'a' + 10);
    if (value >= 'A' && value <= 'F') return static_cast<uint8_t>(value - 'A' + 10);
    return 0xFFU;
}

bool decodeHex(const char *hex, uint8_t *output, size_t output_length) {
    if (strlen(hex) != output_length * 2U) return false;
    for (size_t index = 0; index < output_length; ++index) {
        const uint8_t high = hexNibble(hex[index * 2U]);
        const uint8_t low = hexNibble(hex[index * 2U + 1U]);
        if (high > 0x0FU || low > 0x0FU) return false;
        output[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

size_t canonicalTestBody(uint8_t output[32]) {
    CborWriter writer(output, 32);
    writer.writeMapHeader(2);
    writer.writeUnsigned(0);
    writer.writeUnsigned(2);
    writer.writeUnsigned(1);
    const uint8_t value[] = {1, 2, 3};
    writer.writeBytes(value, sizeof(value));
    return writer.ok() ? writer.size() : 0;
}

bool buildPeerRecord(
    const uint8_t key[32],
    uint32_t connection_id,
    uint64_t sequence,
    const RequestId &request_id,
    const uint8_t *body,
    size_t body_length,
    uint8_t *output,
    size_t &output_length
) {
    RecordHeader header = {};
    header.major = rangelink::protocol::kV2Major;
    header.minor = rangelink::protocol::kV2Minor;
    header.message_type = static_cast<uint16_t>(rangelink::protocol::MessageType::StatusQuery);
    header.flags = static_cast<uint16_t>(rangelink::protocol::RecordFlag::Encrypted);
    header.request_id = request_id;
    header.sequence = sequence;
    header.body_length = static_cast<uint32_t>(body_length);
    if (encodeRecordHeader(header, output) != WireStatus::Ok) return false;
    uint8_t nonce[12] = {};
    writeBe32(nonce, connection_id);
    writeBe64(nonce + 4, sequence);
    uint8_t *ciphertext = output + rangelink::protocol::kRecordHeaderBytes;
    uint8_t *tag = ciphertext + body_length;
    if (CryptoProvider::aes256GcmEncrypt(
            key,
            nonce,
            output,
            rangelink::protocol::kRecordHeaderBytes,
            body,
            body_length,
            ciphertext,
            tag) != CryptoStatus::Ok) {
        return false;
    }
    output_length = rangelink::protocol::kRecordHeaderBytes + body_length +
        rangelink::protocol::kAeadTagBytes;
    return true;
}

void p256OrderMinus(const uint8_t value[32], uint8_t result[32]) {
    const uint8_t order[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    };
    int borrow = 0;
    for (int index = 31; index >= 0; --index) {
        int difference = static_cast<int>(order[index]) - value[index] - borrow;
        if (difference < 0) {
            difference += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        result[index] = static_cast<uint8_t>(difference);
    }
}

} // namespace

bool testV2WireFragmentationAndRecords() {
    uint8_t body[32] = {};
    const size_t body_length = canonicalTestBody(body);
    RL_CHECK(body_length != 0);
    uint8_t record[128] = {};
    RecordHeader header = {};
    header.major = rangelink::protocol::kV2Major;
    header.minor = rangelink::protocol::kV2Minor;
    header.message_type = static_cast<uint16_t>(rangelink::protocol::MessageType::ClientHello);
    header.flags = 0;
    header.request_id = fixedValue<RequestId>(3);
    header.sequence = 0;
    header.body_length = static_cast<uint32_t>(body_length);
    RL_CHECK_EQ(encodeRecordHeader(header, record), WireStatus::Ok);
    memcpy(record + rangelink::protocol::kRecordHeaderBytes, body, body_length);
    const size_t record_length = rangelink::protocol::kRecordHeaderBytes + body_length;
    RecordHeader parsed = {};
    size_t expected_length = 0;
    RL_CHECK_EQ(parseRecordHeader(record, record_length, parsed, expected_length), WireStatus::Ok);
    RL_CHECK_EQ(expected_length, record_length);
    RL_CHECK_EQ(parsed.message_type, header.message_type);

    FragmentReassembler reassembler;
    const size_t first_payload = 17;
    uint8_t fragment[80] = {};
    FragmentHeader fragment_header = {1U, 0x01020304U, 0,
                                      static_cast<uint16_t>(record_length)};
    RL_CHECK_EQ(encodeFragmentHeader(fragment_header, fragment), WireStatus::Ok);
    memcpy(fragment + 12, record, first_payload);
    RL_CHECK_EQ(reassembler.accept(fragment, 12 + first_payload, 10), WireStatus::InProgress);

    fragment_header.flags = 0;
    fragment_header.offset = static_cast<uint16_t>(first_payload);
    RL_CHECK_EQ(encodeFragmentHeader(fragment_header, fragment), WireStatus::Ok);
    const size_t second_payload = 13;
    memcpy(fragment + 12, record + first_payload, second_payload);
    RL_CHECK_EQ(reassembler.accept(fragment, 12 + second_payload, 11), WireStatus::InProgress);

    fragment_header.flags = 2U;
    fragment_header.offset = static_cast<uint16_t>(first_payload + second_payload);
    const size_t final_payload = record_length - first_payload - second_payload;
    RL_CHECK_EQ(encodeFragmentHeader(fragment_header, fragment), WireStatus::Ok);
    memcpy(fragment + 12, record + first_payload + second_payload, final_payload);
    RL_CHECK_EQ(reassembler.accept(fragment, 12 + final_payload, 12), WireStatus::Complete);
    RL_CHECK(reassembler.complete());
    RL_CHECK_EQ(reassembler.recordLength(), record_length);
    RL_CHECK(memcmp(reassembler.record(), record, record_length) == 0);

    reassembler.reset();
    FragmentEmitter emitter;
    RL_CHECK_EQ(emitter.begin(record, record_length, 0xAABBCCDDU,
                              rangelink::protocol::kMinimumAttMtu), WireStatus::Ok);
    WireStatus emitted = WireStatus::InProgress;
    uint64_t fragment_time = 13;
    while (emitter.active()) {
        size_t emitted_length = 0;
        emitted = emitter.next(fragment, sizeof(fragment), emitted_length);
        RL_CHECK(emitted == WireStatus::InProgress || emitted == WireStatus::Complete);
        const WireStatus accepted = reassembler.accept(
            fragment, emitted_length, fragment_time++
        );
        RL_CHECK(accepted == WireStatus::InProgress || accepted == WireStatus::Complete);
        RL_CHECK_EQ(accepted == WireStatus::Complete, emitted == WireStatus::Complete);
    }
    RL_CHECK_EQ(emitted, WireStatus::Complete);
    RL_CHECK(reassembler.complete());
    RL_CHECK_EQ(reassembler.recordLength(), record_length);
    RL_CHECK(memcmp(reassembler.record(), record, record_length) == 0);
    RL_CHECK_EQ(emitter.begin(record, record_length, 0,
                              rangelink::protocol::kMinimumAttMtu),
                WireStatus::InvalidTransfer);
    RL_CHECK_EQ(emitter.begin(record, record_length, 1,
                              rangelink::protocol::kMinimumAttMtu - 1U),
                WireStatus::InvalidTransfer);

    reassembler.reset();
    fragment_header.flags = 1U;
    fragment_header.offset = 0;
    RL_CHECK_EQ(encodeFragmentHeader(fragment_header, fragment), WireStatus::Ok);
    memcpy(fragment + 12, record, first_payload);
    RL_CHECK_EQ(reassembler.accept(fragment, 12 + first_payload, 20), WireStatus::InProgress);
    RL_CHECK_EQ(reassembler.tick(20 + rangelink::protocol::kReassemblyTimeoutMs), WireStatus::Timeout);

    fragment_header.flags = 1U;
    fragment_header.offset = 1;
    RL_CHECK_EQ(encodeFragmentHeader(fragment_header, fragment), WireStatus::Ok);
    RL_CHECK_EQ(reassembler.accept(fragment, 13, 30), WireStatus::InvalidTransfer);
    fragment[3] = 0x80U;
    FragmentHeader ignored = {};
    RL_CHECK_EQ(parseFragmentHeader(fragment, 13, ignored), WireStatus::UnknownFlags);
    return true;
}

bool testCanonicalCborStrictness() {
    uint8_t encoded[64] = {};
    CborWriter writer(encoded, sizeof(encoded));
    writer.writeMapHeader(3);
    writer.writeUnsigned(0);
    writer.writeUnsigned(23);
    writer.writeUnsigned(1);
    writer.writeText("현관", sizeof("현관") - 1U);
    writer.writeUnsigned(2);
    writer.writeBoolean(true);
    RL_CHECK(writer.ok());
    RL_CHECK_EQ(validateCanonicalCbor(encoded, writer.size()), CborStatus::Ok);

    CborReader reader(encoded, writer.size());
    size_t fields = 0;
    RL_CHECK_EQ(reader.readMapHeader(fields), CborStatus::Ok);
    RL_CHECK_EQ(fields, 3U);
    uint64_t key = 0;
    uint64_t integer = 0;
    RL_CHECK_EQ(reader.readUnsigned(key), CborStatus::Ok);
    RL_CHECK_EQ(reader.readUnsigned(integer), CborStatus::Ok);
    RL_CHECK_EQ(integer, 23U);

    const uint8_t non_minimal[] = {0x18, 0x17};
    const uint8_t indefinite[] = {0x9F, 0x01, 0xFF};
    const uint8_t duplicate_keys[] = {0xA2, 0x00, 0x01, 0x00, 0x02};
    const uint8_t unsorted_keys[] = {0xA2, 0x01, 0x01, 0x00, 0x02};
    const uint8_t text_key[] = {0xA1, 0x61, 'x', 0x01};
    const uint8_t invalid_utf8[] = {0x61, 0x80};
    const uint8_t trailing[] = {0x01, 0x02};
    RL_CHECK_EQ(validateCanonicalCbor(non_minimal, sizeof(non_minimal)), CborStatus::NonCanonical);
    RL_CHECK_EQ(validateCanonicalCbor(indefinite, sizeof(indefinite)), CborStatus::UnsupportedType);
    RL_CHECK_EQ(
        validateCanonicalCbor(duplicate_keys, sizeof(duplicate_keys)),
        CborStatus::DuplicateOrUnsortedKey
    );
    RL_CHECK_EQ(
        validateCanonicalCbor(unsorted_keys, sizeof(unsorted_keys)),
        CborStatus::DuplicateOrUnsortedKey
    );
    RL_CHECK_EQ(validateCanonicalCbor(text_key, sizeof(text_key)), CborStatus::UnexpectedType);
    RL_CHECK_EQ(validateCanonicalCbor(invalid_utf8, sizeof(invalid_utf8)), CborStatus::InvalidUtf8);
    RL_CHECK_EQ(validateCanonicalCbor(trailing, sizeof(trailing)), CborStatus::TrailingData);
    return true;
}

bool testProductionCryptoKnownAnswers() {
    // RFC 4493 section 4 covers empty, complete and padded final CMAC blocks.
    // These known answers also exercise the FiraCrypto-style context reuse.
    uint8_t cmac_key[16] = {};
    uint8_t cmac_message[64] = {};
    RL_CHECK(decodeHex("2b7e151628aed2a6abf7158809cf4f3c", cmac_key, sizeof(cmac_key)));
    RL_CHECK(decodeHex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        cmac_message, sizeof(cmac_message)));
    const size_t cmac_lengths[] = {0, 16, 40, 64};
    const char *cmac_answers[] = {
        "bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c",
        "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe",
    };
    for (size_t index = 0; index < 4; ++index) {
        uint8_t actual[16] = {};
        uint8_t expected[16] = {};
        RL_CHECK(decodeHex(cmac_answers[index], expected, sizeof(expected)));
        RL_CHECK_EQ(CryptoProvider::aes128Cmac(cmac_key,
            cmac_lengths[index] == 0 ? nullptr : cmac_message,
            cmac_lengths[index], actual), CryptoStatus::Ok);
        RL_CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
    }
    const uint8_t abc[] = {'a', 'b', 'c'};
    const ByteSpan abc_span = {abc, sizeof(abc)};
    uint8_t digest[32] = {};
    uint8_t expected_digest[32] = {};
    RL_CHECK(decodeHex(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        expected_digest,
        sizeof(expected_digest)
    ));
    RL_CHECK_EQ(CryptoProvider::sha256(&abc_span, 1, digest), CryptoStatus::Ok);
    RL_CHECK(memcmp(digest, expected_digest, sizeof(digest)) == 0);

    uint8_t ikm[22] = {};
    memset(ikm, 0x0B, sizeof(ikm));
    uint8_t salt[13] = {};
    uint8_t info_bytes[10] = {};
    for (size_t index = 0; index < sizeof(salt); ++index) salt[index] = static_cast<uint8_t>(index);
    for (size_t index = 0; index < sizeof(info_bytes); ++index) {
        info_bytes[index] = static_cast<uint8_t>(0xF0U + index);
    }
    const ByteSpan info = {info_bytes, sizeof(info_bytes)};
    uint8_t hkdf[32] = {};
    uint8_t expected_hkdf[32] = {};
    RL_CHECK(decodeHex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
        expected_hkdf,
        sizeof(expected_hkdf)
    ));
    RL_CHECK_EQ(
        CryptoProvider::hkdfSha256(salt, sizeof(salt), ikm, sizeof(ikm), &info, 1,
                                   hkdf, sizeof(hkdf)),
        CryptoStatus::Ok
    );
    RL_CHECK(memcmp(hkdf, expected_hkdf, sizeof(hkdf)) == 0);

    uint8_t key[32] = {};
    uint8_t nonce[12] = {};
    uint8_t plaintext[16] = {};
    uint8_t ciphertext[16] = {};
    uint8_t tag[16] = {};
    uint8_t expected_ciphertext[16] = {};
    uint8_t expected_tag[16] = {};
    RL_CHECK(decodeHex("cea7403d4d606b6e074ec5d3baf39d18", expected_ciphertext, 16));
    RL_CHECK(decodeHex("d0d1c8a799996bf0265b98b5d48ab919", expected_tag, 16));
    RL_CHECK_EQ(
        CryptoProvider::aes256GcmEncrypt(key, nonce, nullptr, 0, plaintext, 16,
                                         ciphertext, tag),
        CryptoStatus::Ok
    );
    RL_CHECK(memcmp(ciphertext, expected_ciphertext, 16) == 0);
    RL_CHECK(memcmp(tag, expected_tag, 16) == 0);
    uint8_t decrypted[16] = {};
    RL_CHECK_EQ(
        CryptoProvider::aes256GcmDecrypt(key, nonce, nullptr, 0, ciphertext, 16, tag, decrypted),
        CryptoStatus::Ok
    );
    tag[0] ^= 1U;
    RL_CHECK_EQ(
        CryptoProvider::aes256GcmDecrypt(key, nonce, nullptr, 0, ciphertext, 16, tag, decrypted),
        CryptoStatus::AuthenticationFailure
    );
    return true;
}

bool testP256AndSecureChannelLifecycle() {
    uint8_t first_private[32] = {};
    uint8_t first_public[65] = {};
    uint8_t second_private[32] = {};
    uint8_t second_public[65] = {};
    RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(first_private, first_public), CryptoStatus::Ok);
    RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(second_private, second_public), CryptoStatus::Ok);
    uint8_t first_shared[32] = {};
    uint8_t second_shared[32] = {};
    RL_CHECK_EQ(CryptoProvider::p256Ecdh(first_private, second_public, first_shared), CryptoStatus::Ok);
    RL_CHECK_EQ(CryptoProvider::p256Ecdh(second_private, first_public, second_shared), CryptoStatus::Ok);
    RL_CHECK(memcmp(first_shared, second_shared, 32) == 0);

    const uint8_t signed_value[] = {1, 3, 3, 7};
    const ByteSpan signed_span = {signed_value, sizeof(signed_value)};
    uint8_t signature[64] = {};
    RL_CHECK_EQ(
        CryptoProvider::p256SignRawLowS(first_private, &signed_span, 1, signature),
        CryptoStatus::Ok
    );
    RL_CHECK_EQ(
        CryptoProvider::p256VerifyRawLowS(first_public, &signed_span, 1, signature),
        CryptoStatus::Ok
    );
    uint8_t high_s_signature[64] = {};
    memcpy(high_s_signature, signature, 32);
    p256OrderMinus(signature + 32, high_s_signature + 32);
    RL_CHECK_EQ(
        CryptoProvider::p256VerifyRawLowS(first_public, &signed_span, 1, high_s_signature),
        CryptoStatus::InvalidSignature
    );

    HandshakeInputs inputs = {};
    for (size_t index = 0; index < 32; ++index) {
        inputs.client_nonce[index] = static_cast<uint8_t>(index);
        inputs.server_nonce[index] = static_cast<uint8_t>(index + 32U);
        inputs.hello_transcript_hash[index] = static_cast<uint8_t>(index + 64U);
        inputs.ecdh_shared_secret[index] = static_cast<uint8_t>(index + 96U);
    }
    inputs.connection_id = 0x01020304U;
    ChannelSecrets secrets = {};
    RL_CHECK_EQ(deriveChannelSecrets(inputs, secrets), CryptoStatus::Ok);
    uint8_t expected_client_key[32] = {};
    uint8_t expected_server_key[32] = {};
    uint8_t expected_channel_id[16] = {};
    RL_CHECK(decodeHex(
        "6769717dfbaa46cfce1abb00be201dac9e5a05b85aceb26a45e6412a6a6c9e6c",
        expected_client_key,
        32
    ));
    RL_CHECK(decodeHex(
        "42777e2efe023fc80db9bff5c0f1162be85de6506265bbc92b45aaeb5f0f6dd3",
        expected_server_key,
        32
    ));
    RL_CHECK(decodeHex("7595298063931fde36498839330e0975", expected_channel_id, 16));
    RL_CHECK(memcmp(secrets.client_to_server_key, expected_client_key, 32) == 0);
    RL_CHECK(memcmp(secrets.server_to_client_key, expected_server_key, 32) == 0);
    RL_CHECK(memcmp(secrets.secure_channel_id, expected_channel_id, 16) == 0);

    uint8_t response_cache[rangelink::protocol::kMaxRecordBytes] = {};
    BoardSecureChannel channel(response_cache, sizeof(response_cache));
    RL_CHECK(channel.install(secrets));
    uint8_t body[32] = {};
    const size_t body_length = canonicalTestBody(body);
    const RequestId request_id = fixedValue<RequestId>(9);
    uint8_t incoming[128] = {};
    size_t incoming_length = 0;
    RL_CHECK(buildPeerRecord(secrets.client_to_server_key, secrets.connection_id, 1,
                             request_id, body, body_length, incoming, incoming_length));
    uint8_t opened_body[64] = {};
    OpenedRecord opened = {};
    RL_CHECK_EQ(
        channel.open(incoming, incoming_length, opened_body, sizeof(opened_body), opened),
        SecureRecordStatus::Ok
    );
    RL_CHECK_EQ(opened.header.sequence, 1U);
    RL_CHECK(memcmp(opened.body, body, body_length) == 0);
    RL_CHECK_EQ(
        channel.open(incoming, incoming_length, opened_body, sizeof(opened_body), opened),
        SecureRecordStatus::ExactDuplicate
    );

    uint8_t changed_body[32] = {};
    memcpy(changed_body, body, body_length);
    changed_body[2] ^= 1U;
    RL_CHECK_EQ(validateCanonicalCbor(changed_body, body_length), CborStatus::Ok);
    RL_CHECK(buildPeerRecord(secrets.client_to_server_key, secrets.connection_id, 1,
                             request_id, changed_body, body_length, incoming, incoming_length));
    RL_CHECK_EQ(
        channel.open(incoming, incoming_length, opened_body, sizeof(opened_body), opened),
        SecureRecordStatus::SequenceConflict
    );

    RL_CHECK(buildPeerRecord(secrets.client_to_server_key, secrets.connection_id, 3,
                             request_id, body, body_length, incoming, incoming_length));
    RL_CHECK_EQ(
        channel.open(incoming, incoming_length, opened_body, sizeof(opened_body), opened),
        SecureRecordStatus::OutOfOrder
    );
    RL_CHECK_EQ(channel.highestReceiveSequence(), 1U);
    RL_CHECK(buildPeerRecord(secrets.client_to_server_key, secrets.connection_id, 2,
                             request_id, body, body_length, incoming, incoming_length));
    incoming[incoming_length - 1U] ^= 1U;
    RL_CHECK_EQ(
        channel.open(incoming, incoming_length, opened_body, sizeof(opened_body), opened),
        SecureRecordStatus::CryptoFailure
    );
    RL_CHECK_EQ(channel.highestReceiveSequence(), 1U);
    incoming[incoming_length - 1U] ^= 1U;
    RL_CHECK_EQ(
        channel.open(incoming, incoming_length, opened_body, sizeof(opened_body), opened),
        SecureRecordStatus::Ok
    );

    // BLE's exact retry is only for the latest request. Keeping a historical
    // fingerprint must never revive an earlier request after sequence advances.
    RL_CHECK(buildPeerRecord(secrets.client_to_server_key, secrets.connection_id, 1,
        request_id, body, body_length, incoming, incoming_length));
    RL_CHECK_EQ(channel.open(incoming, incoming_length, opened_body, sizeof(opened_body), opened),
        SecureRecordStatus::OutOfOrder);
    RL_CHECK_EQ(channel.highestReceiveSequence(), 2U);

    uint8_t sealed[128] = {};
    size_t sealed_length = 0;
    RL_CHECK_EQ(
        channel.seal(
            static_cast<uint16_t>(rangelink::protocol::MessageType::Ack),
            static_cast<uint16_t>(rangelink::protocol::RecordFlag::Response),
            request_id,
            body,
            body_length,
            sealed,
            sizeof(sealed),
            sealed_length
        ),
        SecureRecordStatus::Ok
    );
    RL_CHECK_EQ(channel.nextTransmitSequence(), 2U);
    RL_CHECK_EQ(channel.lastEncodedRecordLength(), sealed_length);
    RL_CHECK(memcmp(channel.lastEncodedRecord(), sealed, sealed_length) == 0);

    // A caller-sized replay cache must reject oversized responses before consuming
    // a nonce and scrub only its own region when the channel is destroyed.
    uint8_t guarded_cache[130];
    memset(guarded_cache, 0xa5, sizeof(guarded_cache));
    {
        BoardSecureChannel small_channel(guarded_cache + 1, sizeof(guarded_cache) - 2);
        RL_CHECK(small_channel.install(secrets));
        uint8_t too_large[100] = {};
        too_large[0] = 0x58; // Canonical CBOR byte string, 98 bytes.
        too_large[1] = 98;
        uint8_t larger_output[256] = {};
        size_t larger_length = 99;
        RL_CHECK_EQ(small_channel.seal(
            static_cast<uint16_t>(rangelink::protocol::MessageType::Ack),
            static_cast<uint16_t>(rangelink::protocol::RecordFlag::Response),
            request_id, too_large, sizeof(too_large), larger_output,
            sizeof(larger_output), larger_length), SecureRecordStatus::ResourceLimit);
        RL_CHECK_EQ(small_channel.nextTransmitSequence(), 1U);
        RL_CHECK_EQ(small_channel.lastEncodedRecordLength(), 0U);
        RL_CHECK_EQ(small_channel.seal(
            static_cast<uint16_t>(rangelink::protocol::MessageType::Ack),
            static_cast<uint16_t>(rangelink::protocol::RecordFlag::Response),
            request_id, body, body_length, sealed, sizeof(sealed), sealed_length),
            SecureRecordStatus::Ok);
        RL_CHECK(memcmp(guarded_cache + 1, sealed, sealed_length) == 0);
    }
    RL_CHECK_EQ(guarded_cache[0], 0xa5);
    RL_CHECK_EQ(guarded_cache[129], 0xa5);
    for (size_t index = 1; index < 129; ++index) RL_CHECK_EQ(guarded_cache[index], 0);
    BoardSecureChannel missing_cache(nullptr, 0);
    RL_CHECK(!missing_cache.install(secrets));

    CryptoProvider::secureZero(first_private, sizeof(first_private));
    CryptoProvider::secureZero(second_private, sizeof(second_private));
    CryptoProvider::secureZero(first_shared, sizeof(first_shared));
    CryptoProvider::secureZero(second_shared, sizeof(second_shared));
    CryptoProvider::secureZero(&secrets, sizeof(secrets));
    return true;
}

bool testProvisionedStsKnownAnswerAndTamper() {
    // Android FiRa STS_CONFIG_PROVISIONED is 3. Expected values come from
    // the independent Python AES-CMAC/AES-CCM profile fixture, not a round trip.
    RL_CHECK(ProvisionedStsCrypto::selfTest());
    ProvisionedStsConfig config = {};
    config.session_id = 0x01234567U;
    config.channel = 9;
    config.preamble_code_index = 10;
    config.slot_duration_rstu = 2400;
    memcpy(config.session_key, "DynamicSTSNoRot0", 16);
    ProvisionedStsMaterial material = {};
    RL_CHECK_EQ(ProvisionedStsCrypto::derive(config, material), PstsStatus::Ok);

    uint8_t expected[16] = {};
    RL_CHECK(decodeHex("477467F08DF81DDEDCBA4CA2A0B17468", expected, 16));
    RL_CHECK(memcmp(material.config_digest, expected, 16) == 0);
    RL_CHECK(decodeHex("6B7CDE5DDBF449675FFF089967109A30", expected, 16));
    RL_CHECK(memcmp(material.privacy_key, expected, 16) == 0);
    RL_CHECK(decodeHex("53DB93B18D189816977BC661B7DA1B7D", expected, 16));
    RL_CHECK(memcmp(material.data_protection_key, expected, 16) == 0);
    RL_CHECK_EQ(material.phy_sts_index_init, 0x4630CD1BU);
    RL_CHECK_EQ(material.crypto_sts_index, 0x4630CD1BU);
    RL_CHECK(decodeHex("4AA015DBE81B8E0DE08919ACD32F38F7", expected, 16));
    RL_CHECK(memcmp(material.authentication_iv, expected, 16) == 0);
    RL_CHECK(decodeHex("1FF5E7E5C3C55849AED85E3679B7D57B", expected, 16));
    RL_CHECK(memcmp(material.authentication_key, expected, 16) == 0);
    RL_CHECK(decodeHex("BB152A7F485F020846C980D23A7EFCEB", expected, 16));
    RL_CHECK(memcmp(material.payload_key, expected, 16) == 0);
    RL_CHECK(decodeHex("4AA015DBE81B8E0D4630CD1B532F38F7", expected, 16));
    RL_CHECK(memcmp(material.sts_v, expected, 16) == 0);

    // Exact wire bytes for the hardware-verified KEY0..3 / IV0..3 mapping.
    // The burst must match eight little-endian register writes and stay in bounds.
    uint8_t registers[34] = {};
    registers[0] = 0xA5;
    registers[33] = 0x5A;
    ProvisionedStsCrypto::encodeDw3000Registers(material.authentication_key, registers + 1);
    ProvisionedStsCrypto::encodeDw3000Registers(material.sts_v, registers + 17);
    uint8_t expected_registers[32] = {};
    RL_CHECK(decodeHex(
        "7BD5B779365ED8AE4958C5C3E5E7F51FF7382F531BCD30460D8E1BE8DB15A04A",
        expected_registers, sizeof(expected_registers)));
    RL_CHECK(memcmp(registers + 1, expected_registers, sizeof(expected_registers)) == 0);
    RL_CHECK_EQ(registers[0], 0xA5);
    RL_CHECK_EQ(registers[33], 0x5A);

    uint8_t header_plaintext[16] = {};
    uint8_t header_ciphertext[16] = {};
    uint8_t header_recovered[16] = {};
    RL_CHECK(decodeHex(
        "0808080808080808674523011BCD3046",
        header_plaintext,
        sizeof(header_plaintext)
    ));
    RL_CHECK_EQ(
        ProvisionedStsCrypto::encryptHeaderInformation(
            material, header_plaintext, header_ciphertext),
        PstsStatus::Ok
    );
    RL_CHECK(decodeHex(
        "1668BECB21554413A8DD912B6BCD098A",
        expected,
        sizeof(expected)
    ));
    RL_CHECK(memcmp(header_ciphertext, expected, sizeof(expected)) == 0);
    RL_CHECK_EQ(
        ProvisionedStsCrypto::decryptHeaderInformation(
            material, header_ciphertext, header_recovered),
        PstsStatus::Ok
    );
    RL_CHECK(memcmp(header_recovered, header_plaintext,
                    sizeof(header_plaintext)) == 0);

    uint32_t words[4] = {};
    ProvisionedStsCrypto::encodeDw3000Words(material.authentication_key, words);
    RL_CHECK_EQ(words[0], 0x79B7D57BU);
    RL_CHECK_EQ(words[1], 0xAED85E36U);
    RL_CHECK_EQ(words[2], 0xC3C55849U);
    RL_CHECK_EQ(words[3], 0x1FF5E7E5U);
    ProvisionedStsCrypto::encodeDw3000Words(material.sts_v, words);
    RL_CHECK_EQ(words[0], 0x532F38F7U);
    RL_CHECK_EQ(words[1], 0x4630CD1BU);
    RL_CHECK_EQ(words[2], 0xE81B8E0DU);
    RL_CHECK_EQ(words[3], 0x4AA015DBU);

    uint8_t plain[57] = {};
    uint8_t secured[65] = {};
    RL_CHECK(decodeHex(
        "492BA2AA261300FF185A1668BECB21554413A8DD912B6BCD098A003F1B90FF185A03050000034255010444550307425505094255090A44550B",
        plain,
        sizeof(plain)
    ));
    RL_CHECK(decodeHex(
        "492BA2AA261300FF185A1668BECB21554413A8DD912B6BCD098A003F45126493BB64EAFB7215CEA0331B5F26E9F4FC41073E644662E381F0B7587F02B111BE6AA3",
        secured,
        sizeof(secured)
    ));
    // Opaque on-air MAC octets are little-endian; CCM uses numeric big-endian.
    const uint8_t source_address[2] = {0xA1, 0xAA};
    uint8_t ciphertext[29] = {};
    uint8_t tag[8] = {};
    RL_CHECK_EQ(
        ProvisionedStsCrypto::encryptPayload(
            material,
            source_address,
            sizeof(source_address),
            material.crypto_sts_index,
            plain,
            28,
            plain + 28,
            sizeof(plain) - 28,
            ciphertext,
            tag
        ),
        PstsStatus::Ok
    );
    RL_CHECK(memcmp(ciphertext, secured + 28, sizeof(ciphertext)) == 0);
    RL_CHECK(memcmp(tag, secured + 28 + sizeof(ciphertext), sizeof(tag)) == 0);
    uint8_t decrypted[29] = {};
    RL_CHECK_EQ(
        ProvisionedStsCrypto::decryptPayload(
            material,
            source_address,
            sizeof(source_address),
            material.crypto_sts_index,
            secured,
            28,
            secured + 28,
            sizeof(decrypted),
            secured + 57,
            decrypted
        ),
        PstsStatus::Ok
    );
    RL_CHECK(memcmp(decrypted, plain + 28, sizeof(decrypted)) == 0);
    secured[64] ^= 1U;
    RL_CHECK_EQ(
        ProvisionedStsCrypto::decryptPayload(
            material,
            source_address,
            sizeof(source_address),
            material.crypto_sts_index,
            secured,
            28,
            secured + 28,
            sizeof(decrypted),
            secured + 57,
            decrypted
        ),
        PstsStatus::AuthenticationFailure
    );
    config.slot_duration_rstu = 2000;
    RL_CHECK_EQ(ProvisionedStsCrypto::derive(config, material), PstsStatus::InvalidConfiguration);
    uint8_t material_or = 0;
    const uint8_t *material_bytes = reinterpret_cast<const uint8_t *>(&material);
    for (size_t index = 0; index < sizeof(material); ++index) material_or |= material_bytes[index];
    RL_CHECK_EQ(material_or, 0U);
    ProvisionedStsCrypto::clear(material);
    return true;
}
