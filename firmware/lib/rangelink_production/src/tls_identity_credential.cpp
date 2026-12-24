#include "rangelink_production/tls_identity_credential.h"

#include <new>
#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kMagic[4] = {'T', 'L', 'C', '1'};

void write16(uint8_t *output, uint16_t value) {
    output[0] = static_cast<uint8_t>(value >> 8U);
    output[1] = static_cast<uint8_t>(value);
}

void write32(uint8_t *output, uint32_t value) {
    for (size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<uint8_t>(value >> (24U - index * 8U));
    }
}

void write64(uint8_t *output, uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
    }
}

uint16_t read16(const uint8_t *input) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(input[0]) << 8U) | input[1]);
}

uint32_t read32(const uint8_t *input) {
    uint32_t value = 0;
    for (size_t index = 0; index < 4; ++index) value = (value << 8U) | input[index];
    return value;
}

uint64_t read64(const uint8_t *input) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) value = (value << 8U) | input[index];
    return value;
}

void writeDescriptor(uint8_t *output, size_t &offset,
                     const TlsIdentityDescriptor &value) {
    write64(output + offset, value.generation); offset += 8;
    memcpy(output + offset, value.certificate_sha256, 32); offset += 32;
    memcpy(output + offset, value.spki_sha256, 32); offset += 32;
    memcpy(output + offset, value.private_key_sha256, 32); offset += 32;
    write64(output + offset, value.not_before_epoch_ms); offset += 8;
    write64(output + offset, value.not_after_epoch_ms); offset += 8;
}

void readDescriptor(const uint8_t *input, size_t &offset,
                    TlsIdentityDescriptor &value) {
    value.generation = read64(input + offset); offset += 8;
    memcpy(value.certificate_sha256, input + offset, 32); offset += 32;
    memcpy(value.spki_sha256, input + offset, 32); offset += 32;
    memcpy(value.private_key_sha256, input + offset, 32); offset += 32;
    value.not_before_epoch_ms = read64(input + offset); offset += 8;
    value.not_after_epoch_ms = read64(input + offset); offset += 8;
}

bool descriptorEqual(
    const TlsIdentityDescriptor &left,
    const TlsIdentityDescriptor &right
) {
    return left.generation == right.generation &&
        left.not_before_epoch_ms == right.not_before_epoch_ms &&
        left.not_after_epoch_ms == right.not_after_epoch_ms &&
        CryptoProvider::constantTimeEqual(
            left.certificate_sha256, right.certificate_sha256, 32) &&
        CryptoProvider::constantTimeEqual(left.spki_sha256, right.spki_sha256, 32) &&
        CryptoProvider::constantTimeEqual(
            left.private_key_sha256, right.private_key_sha256, 32);
}

bool digestMatches(const uint8_t *value, size_t length, const uint8_t expected[32]) {
    uint8_t actual[32] = {};
    const ByteSpan span = {value, length};
    const bool matched = CryptoProvider::sha256(&span, 1, actual) == CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(actual, expected, sizeof(actual));
    CryptoProvider::secureZero(actual, sizeof(actual));
    return matched;
}

bool allZero(const uint8_t *value, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= value[index];
    return aggregate == 0;
}

} // namespace

bool tlsIdentityCredentialValid(const TlsIdentityCredential &credential) {
    return tlsIdentityDescriptorValid(credential.descriptor) &&
        credential.certificate_length != 0 &&
        credential.certificate_length <= sizeof(credential.certificate_der) &&
        credential.private_key_length != 0 &&
        credential.private_key_length <= sizeof(credential.private_key_der) &&
        digestMatches(credential.certificate_der,
                      credential.certificate_length,
                      credential.descriptor.certificate_sha256) &&
        digestMatches(credential.private_key_der,
                      credential.private_key_length,
                      credential.descriptor.private_key_sha256);
}

TlsIdentityCredentialStatus encodeTlsIdentityCredential(
    const TlsIdentityCredential &credential,
    uint8_t *output,
    size_t capacity
) {
    if (output == nullptr || capacity < kTlsIdentityCredentialRecordBytes) {
        return TlsIdentityCredentialStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(output, kTlsIdentityCredentialRecordBytes);
    if (!tlsIdentityCredentialValid(credential)) {
        return TlsIdentityCredentialStatus::DigestMismatch;
    }
    size_t offset = 0;
    memcpy(output + offset, kMagic, sizeof(kMagic)); offset += sizeof(kMagic);
    write16(output + offset, kTlsIdentityCredentialSchemaVersion); offset += 2;
    write16(output + offset, kTlsIdentityCredentialRecordBytes); offset += 2;
    writeDescriptor(output, offset, credential.descriptor);
    write16(output + offset, credential.certificate_length); offset += 2;
    write16(output + offset, credential.private_key_length); offset += 2;
    memcpy(output + offset, credential.certificate_der,
           credential.certificate_length);
    offset += kTlsIdentityCertificateMaximumBytes;
    memcpy(output + offset, credential.private_key_der,
           credential.private_key_length);
    offset += kTlsIdentityPrivateKeyMaximumBytes;
    if (offset > kTlsIdentityCredentialRecordBytes - 4U) {
        CryptoProvider::secureZero(output, kTlsIdentityCredentialRecordBytes);
        return TlsIdentityCredentialStatus::InvalidRecord;
    }
    write32(output + kTlsIdentityCredentialRecordBytes - 4U,
            crc32(output, kTlsIdentityCredentialRecordBytes - 4U));
    return TlsIdentityCredentialStatus::Ok;
}

TlsIdentityCredentialStatus decodeTlsIdentityCredential(
    const uint8_t *input,
    size_t length,
    TlsIdentityCredential &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (input == nullptr) return TlsIdentityCredentialStatus::InvalidArgument;
    if (length != kTlsIdentityCredentialRecordBytes ||
        memcmp(input, kMagic, sizeof(kMagic)) != 0) {
        return TlsIdentityCredentialStatus::InvalidRecord;
    }
    const uint16_t schema = read16(input + 4);
    if (schema > kTlsIdentityCredentialSchemaVersion) {
        return TlsIdentityCredentialStatus::FutureSchema;
    }
    if (schema != kTlsIdentityCredentialSchemaVersion ||
        read16(input + 6) != kTlsIdentityCredentialRecordBytes ||
        read32(input + length - 4U) != crc32(input, length - 4U)) {
        return TlsIdentityCredentialStatus::InvalidRecord;
    }
    size_t offset = 8;
    readDescriptor(input, offset, output.descriptor);
    output.certificate_length = read16(input + offset); offset += 2;
    output.private_key_length = read16(input + offset); offset += 2;
    if (output.certificate_length == 0 ||
        output.certificate_length > sizeof(output.certificate_der) ||
        output.private_key_length == 0 ||
        output.private_key_length > sizeof(output.private_key_der)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityCredentialStatus::InvalidRecord;
    }
    memcpy(output.certificate_der, input + offset, output.certificate_length);
    if (!allZero(input + offset + output.certificate_length,
                 kTlsIdentityCertificateMaximumBytes -
                     output.certificate_length)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityCredentialStatus::InvalidRecord;
    }
    offset += kTlsIdentityCertificateMaximumBytes;
    memcpy(output.private_key_der, input + offset, output.private_key_length);
    if (!allZero(input + offset + output.private_key_length,
                 kTlsIdentityPrivateKeyMaximumBytes -
                     output.private_key_length) ||
        !allZero(input + offset + kTlsIdentityPrivateKeyMaximumBytes,
                 kTlsIdentityCredentialRecordBytes - 4U - offset -
                     kTlsIdentityPrivateKeyMaximumBytes)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityCredentialStatus::InvalidRecord;
    }
    if (!tlsIdentityCredentialValid(output)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityCredentialStatus::DigestMismatch;
    }
    return TlsIdentityCredentialStatus::Ok;
}

TlsIdentityCredentialStatus writeTlsIdentityCredentialWithReadback(
    TlsIdentityCredentialBlobStore &store,
    uint8_t slot,
    const TlsIdentityCredential &credential,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (slot > 1 || workspace == nullptr ||
        workspace_capacity < kTlsIdentityCredentialRecordBytes * 2U ||
        reinterpret_cast<uintptr_t>(workspace) %
                alignof(TlsIdentityCredential) != 0) {
        return TlsIdentityCredentialStatus::InvalidArgument;
    }
    uint8_t *encoded = workspace;
    uint8_t *readback = workspace + kTlsIdentityCredentialRecordBytes;
    TlsIdentityCredentialStatus status = encodeTlsIdentityCredential(
        credential, encoded, kTlsIdentityCredentialRecordBytes);
    size_t length = 0;
    if (status == TlsIdentityCredentialStatus::Ok) {
        status = store.writeTlsIdentityCredentialSlot(
            slot, encoded, kTlsIdentityCredentialRecordBytes);
    }
    if (status == TlsIdentityCredentialStatus::Ok) {
        status = store.readTlsIdentityCredentialSlot(
            slot, readback, kTlsIdentityCredentialRecordBytes, length);
    }
    if (status == TlsIdentityCredentialStatus::Ok &&
        (length != kTlsIdentityCredentialRecordBytes ||
         !CryptoProvider::constantTimeEqual(encoded, readback, length))) {
        status = TlsIdentityCredentialStatus::ReadbackFailure;
    }
    // The encoded half is dead after exact readback comparison. Reuse that
    // caller-owned, aligned storage for the decoded verification object rather
    // than placing a ~2.7 KiB credential on the task stack.
    TlsIdentityCredential *decoded = nullptr;
    if (status == TlsIdentityCredentialStatus::Ok) {
        decoded = new (static_cast<void *>(encoded)) TlsIdentityCredential{};
        status = decodeTlsIdentityCredential(readback, length, *decoded);
        if (status == TlsIdentityCredentialStatus::Ok &&
            !descriptorEqual(decoded->descriptor, credential.descriptor)) {
            status = TlsIdentityCredentialStatus::ReadbackFailure;
        }
    }
    if (decoded != nullptr) decoded->~TlsIdentityCredential();
    CryptoProvider::secureZero(
        workspace, kTlsIdentityCredentialRecordBytes * 2U);
    return status;
}

TlsIdentityCredentialStatus loadTlsIdentityCredential(
    TlsIdentityCredentialBlobStore &store,
    uint8_t slot,
    const TlsIdentityDescriptor &expected,
    TlsIdentityCredential &output,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (slot > 1 || workspace == nullptr ||
        workspace_capacity < kTlsIdentityCredentialRecordBytes) {
        return TlsIdentityCredentialStatus::InvalidArgument;
    }
    size_t length = 0;
    TlsIdentityCredentialStatus status = store.readTlsIdentityCredentialSlot(
        slot, workspace, kTlsIdentityCredentialRecordBytes, length);
    if (status == TlsIdentityCredentialStatus::Ok) {
        status = decodeTlsIdentityCredential(workspace, length, output);
    }
    if (status == TlsIdentityCredentialStatus::Ok &&
        !descriptorEqual(output.descriptor, expected)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        status = TlsIdentityCredentialStatus::DigestMismatch;
    }
    CryptoProvider::secureZero(workspace, kTlsIdentityCredentialRecordBytes);
    return status;
}

} // namespace production
} // namespace rangelink
