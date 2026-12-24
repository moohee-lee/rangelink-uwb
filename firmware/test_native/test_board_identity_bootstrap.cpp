#include "test_support.h"
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include "rangelink_production/board_identity_bootstrap.h"
#include "rangelink_production/cbor.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/wire.h"

using namespace rangelink::production;

namespace {
std::vector<uint8_t> fixture(const char *name) {
    const std::string source(__FILE__);
    const std::string path = source.substr(0, source.find_last_of('/')) +
        "/../../protocol/fixtures/installed_board_identity/" + name;
    std::ifstream stream(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(stream), {});
}
}

bool testInstalledBoardIdentityProofAndWindow() {
    const auto certificate = fixture("leaf.der");
    const auto private_key = fixture("tls-test-key.der");
    const auto identity = fixture("ble-public.sec1");
    RL_CHECK(!certificate.empty() && !private_key.empty() && identity.size() == 65);
    PersistentProvisioning provisioning = {};
    provisioning.board_identity_provisioned = true;
    provisioning.tls_identity_provisioned = true;
    for (size_t i = 0; i < 16; ++i) provisioning.board_id.bytes[i] = i + 1;
    memcpy(provisioning.board_identity_public_key, identity.data(), identity.size());
    provisioning.tls_certificate_length = certificate.size();
    provisioning.tls_private_key_length = private_key.size();
    memcpy(provisioning.tls_certificate_der, certificate.data(), certificate.size());
    memcpy(provisioning.tls_private_key_der, private_key.data(), private_key.size());
    uint8_t request[80] = {};
    uint8_t nonce[32] = {1};
    CborWriter writer(request + 36, sizeof(request) - 36);
    writer.writeMapHeader(1); writer.writeUnsigned(0); writer.writeBytes(nonce, sizeof(nonce));
    RecordHeader header = {};
    header.major = 2;
    header.message_type = static_cast<uint16_t>(rangelink::protocol::MessageType::BoardIdentityRequest);
    header.request_id.bytes[0] = 1;
    header.body_length = writer.size();
    RL_CHECK_EQ(encodeRecordHeader(header, request), WireStatus::Ok);
    const size_t request_length = 36 + writer.size();
    const auto vector_request = fixture("request.bin");
    RL_CHECK_EQ(vector_request.size(), request_length);
    RL_CHECK(memcmp(vector_request.data(), request, request_length) == 0);
    uint8_t response[kBoardIdentityRecordBytes] = {};
    size_t length = 99;
    RL_CHECK(!buildBoardIdentityResult(provisioning, false, request, request_length,
                                      response, sizeof(response), length));
    RL_CHECK_EQ(length, 0U);
    RL_CHECK(buildBoardIdentityResult(provisioning, true, request, request_length,
                                     response, sizeof(response), length));
    const auto vector_response = fixture("response.bin");
    RL_CHECK_EQ(vector_response.size(), length);
    // ECDSA is randomized; every header and unsigned payload byte must agree.
    RL_CHECK(memcmp(vector_response.data(), response, length - 64) == 0);
    size_t expected_length = 0;
    RL_CHECK_EQ(parseRecordHeader(response, length, header, expected_length), WireStatus::Ok);
    RL_CHECK_EQ(header.message_type, static_cast<uint16_t>(rangelink::protocol::MessageType::BoardIdentityResult));
    RL_CHECK_EQ(header.flags, 2U);
    RL_CHECK_EQ(header.sequence, 0U);
    RL_CHECK_EQ(header.request_id.bytes[0], 1U);
    CborReader reader(response + 36, header.body_length);
    size_t count = 0, field_length = 0;
    uint64_t key = 0;
    const uint8_t *field = nullptr;
    RL_CHECK_EQ(reader.readMapHeader(count), CborStatus::Ok);
    RL_CHECK_EQ(count, 4U);
    for (uint64_t i = 0; i < 3; ++i) {
        RL_CHECK_EQ(reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, i);
        RL_CHECK_EQ(reader.readBytes(field, field_length), CborStatus::Ok);
    }
    const size_t tbs_length = reader.position();
    RL_CHECK_EQ(reader.readUnsigned(key), CborStatus::Ok); RL_CHECK_EQ(key, 3U);
    RL_CHECK_EQ(reader.readBytes(field, field_length), CborStatus::Ok);
    RL_CHECK_EQ(field_length, 64U); RL_CHECK(reader.finished());
    uint8_t signature[64]; memcpy(signature, field, sizeof(signature));
    response[36] = 0xa3;
    const char domain[] = "RangeLink-v2/installed-board-identity";
    const ByteSpan preimage[] = {{reinterpret_cast<const uint8_t *>(domain), sizeof(domain) - 1},
                                {request, request_length}, {response + 36, tbs_length}};
    const unsigned char *cursor = certificate.data();
    X509 *leaf = d2i_X509(nullptr, &cursor, certificate.size());
    RL_CHECK(leaf != nullptr);
    EVP_PKEY *public_key = X509_get_pubkey(leaf);
    EC_KEY *ec = EVP_PKEY_get1_EC_KEY(public_key);
    uint8_t tls_public[65];
    const size_t encoded = EC_POINT_point2oct(EC_KEY_get0_group(ec), EC_KEY_get0_public_key(ec),
        POINT_CONVERSION_UNCOMPRESSED, tls_public, sizeof(tls_public), nullptr);
    EC_KEY_free(ec); EVP_PKEY_free(public_key); X509_free(leaf);
    RL_CHECK_EQ(encoded, 65U);
    RL_CHECK_EQ(CryptoProvider::p256VerifyRawLowS(tls_public, preimage, 3, signature), CryptoStatus::Ok);
    RL_CHECK_EQ(CryptoProvider::p256VerifyRawLowS(tls_public, preimage, 3,
        vector_response.data() + vector_response.size() - 64), CryptoStatus::Ok);
    request[request_length - 1] ^= 1;
    RL_CHECK(CryptoProvider::p256VerifyRawLowS(tls_public, preimage, 3, signature) != CryptoStatus::Ok);
    request[request_length - 1] ^= 1;
    response[36 + 3] ^= 1;
    RL_CHECK(CryptoProvider::p256VerifyRawLowS(tls_public, preimage, 3, signature) != CryptoStatus::Ok);
    RL_CHECK(!buildBoardIdentityResult(provisioning, true, request, request_length,
                                      response, 64, length)); RL_CHECK_EQ(length, 0U);
    request[7] = 2;
    RL_CHECK(!buildBoardIdentityResult(provisioning, true, request, request_length,
                                      response, sizeof(response), length));
    request[7] = 0;
    provisioning.tls_private_key_der[0] ^= 1;
    RL_CHECK(!buildBoardIdentityResult(provisioning, true, request, request_length,
                                      response, sizeof(response), length)); RL_CHECK_EQ(length, 0U);
    provisioning.tls_private_key_der[0] ^= 1;
    // The maximum persisted leaf still fits the single shared response buffer.
    provisioning.tls_certificate_length = sizeof(provisioning.tls_certificate_der);
    RL_CHECK(buildBoardIdentityResult(provisioning, true, request, request_length,
                                     response, sizeof(response), length));
    RL_CHECK(length <= kBoardIdentityRecordBytes);
    return true;
}
