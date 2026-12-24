#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/tls_identity_rotation.h"

namespace rangelink {
namespace production {

constexpr size_t kTlsIdentityCertificateMaximumBytes = 2048;
constexpr size_t kTlsIdentityPrivateKeyMaximumBytes = 512;
constexpr uint16_t kTlsIdentityCredentialSchemaVersion = 1;
constexpr size_t kTlsIdentityCredentialRecordBytes = 2720;

struct TlsIdentityCredential {
    TlsIdentityDescriptor descriptor;
    uint16_t certificate_length;
    uint16_t private_key_length;
    uint8_t certificate_der[kTlsIdentityCertificateMaximumBytes];
    uint8_t private_key_der[kTlsIdentityPrivateKeyMaximumBytes];
};

enum class TlsIdentityCredentialStatus : uint8_t {
    Ok = 0,
    Empty,
    InvalidArgument,
    InvalidRecord,
    DigestMismatch,
    StorageFailure,
    ReadbackFailure,
    FutureSchema,
};

class TlsIdentityCredentialBlobStore {
public:
    virtual ~TlsIdentityCredentialBlobStore() {}
    virtual TlsIdentityCredentialStatus readTlsIdentityCredentialSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) = 0;
    virtual TlsIdentityCredentialStatus writeTlsIdentityCredentialSlot(
        uint8_t slot, const uint8_t *input, size_t length) = 0;
    virtual TlsIdentityCredentialStatus eraseTlsIdentityCredentialSlot(
        uint8_t slot) = 0;
};

bool tlsIdentityCredentialValid(const TlsIdentityCredential &credential);
TlsIdentityCredentialStatus encodeTlsIdentityCredential(
    const TlsIdentityCredential &credential,
    uint8_t *output,
    size_t capacity);
TlsIdentityCredentialStatus decodeTlsIdentityCredential(
    const uint8_t *input,
    size_t length,
    TlsIdentityCredential &output);
TlsIdentityCredentialStatus writeTlsIdentityCredentialWithReadback(
    TlsIdentityCredentialBlobStore &store,
    uint8_t slot,
    const TlsIdentityCredential &credential,
    uint8_t *workspace,
    size_t workspace_capacity);
TlsIdentityCredentialStatus loadTlsIdentityCredential(
    TlsIdentityCredentialBlobStore &store,
    uint8_t slot,
    const TlsIdentityDescriptor &expected,
    TlsIdentityCredential &output,
    uint8_t *workspace,
    size_t workspace_capacity);

} // namespace production
} // namespace rangelink
