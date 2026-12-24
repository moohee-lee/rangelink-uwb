#include "rangelink_production/board_identity_bootstrap.h"

#include "rangelink_production/cbor.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/wire.h"

namespace rangelink {
namespace production {

bool buildBoardIdentityResult(
    const PersistentProvisioning &provisioning, bool registration_window_open,
    const uint8_t *request, size_t request_length,
    uint8_t *response, size_t capacity, size_t &response_length
) {
    response_length = 0;
    if (!registration_window_open || !provisioning.board_identity_provisioned ||
        !provisioning.tls_identity_provisioned || response == nullptr ||
        capacity < protocol::kRecordHeaderBytes ||
        provisioning.tls_certificate_length == 0 ||
        provisioning.tls_certificate_length > sizeof(provisioning.tls_certificate_der)) return false;
    RecordHeader header = {};
    size_t expected_length = 0;
    if (parseRecordHeader(request, request_length, header, expected_length) != WireStatus::Ok ||
        header.message_type != static_cast<uint16_t>(protocol::MessageType::BoardIdentityRequest) ||
        header.flags != 0 || header.sequence != 0) return false;
    const uint8_t *body = request + protocol::kRecordHeaderBytes;
    if (validateCanonicalCbor(body, header.body_length) != CborStatus::Ok) return false;
    CborReader reader(body, header.body_length);
    size_t count = 0, nonce_length = 0;
    uint64_t key = 0;
    const uint8_t *nonce = nullptr;
    if (reader.readMapHeader(count) != CborStatus::Ok || count != 1 ||
        reader.readUnsigned(key) != CborStatus::Ok || key != 0 ||
        reader.readBytes(nonce, nonce_length) != CborStatus::Ok || nonce_length != 32 ||
        !reader.finished()) return false;

    uint8_t *result_body = response + protocol::kRecordHeaderBytes;
    CborWriter writer(result_body, capacity - protocol::kRecordHeaderBytes);
    writer.writeMapHeader(3);
    writer.writeUnsigned(0); writer.writeBytes(provisioning.board_id.bytes, 16);
    writer.writeUnsigned(1); writer.writeBytes(provisioning.board_identity_public_key, 65);
    writer.writeUnsigned(2); writer.writeBytes(provisioning.tls_certificate_der,
                                             provisioning.tls_certificate_length);
    if (!writer.ok()) return false;
    static const char domain[] = "RangeLink-v2/installed-board-identity";
    const ByteSpan preimage[] = {
        {reinterpret_cast<const uint8_t *>(domain), sizeof(domain) - 1},
        {request, request_length}, {result_body, writer.size()},
    };
    uint8_t signature[kP256RawSignatureBytes] = {};
    if (CryptoProvider::p256SignDerKeyRawLowS(
            provisioning.tls_private_key_der, provisioning.tls_private_key_length,
            preimage, 3, signature) != CryptoStatus::Ok) return false;
    // The signed TBS is the closed three-field map; field 3 carries its proof.
    result_body[0] = 0xa4;
    writer.writeUnsigned(3); writer.writeBytes(signature, sizeof(signature));
    CryptoProvider::secureZero(signature, sizeof(signature));
    if (!writer.ok()) return false;
    header.message_type = static_cast<uint16_t>(protocol::MessageType::BoardIdentityResult);
    header.flags = static_cast<uint16_t>(protocol::RecordFlag::Response);
    header.body_length = static_cast<uint32_t>(writer.size());
    if (encodeRecordHeader(header, response) != WireStatus::Ok) return false;
    response_length = protocol::kRecordHeaderBytes + writer.size();
    return true;
}

} // namespace production
} // namespace rangelink
