#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/tls_identity_credential.h"

namespace rangelink {
namespace production {

struct TlsIdentityWrappedCredential {
    TlsIdentityRotationManifest manifest;
    uint16_t certificate_length;
    uint16_t encrypted_private_key_length;
    uint8_t certificate_der[kTlsIdentityCertificateMaximumBytes];
    uint8_t sender_ephemeral_public_key[65];
    uint8_t nonce[12];
    uint8_t encrypted_private_key[kTlsIdentityPrivateKeyMaximumBytes];
    uint8_t authentication_tag[16];
};

enum class TlsIdentityPackageStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    InvalidPackage,
    KeyAgreementFailure,
    DecryptionFailure,
    DigestMismatch,
};

TlsIdentityPackageStatus deriveTlsIdentityPackageKey(
    const uint8_t local_private_key[32],
    const uint8_t peer_public_key[65],
    const uint8_t board_id[16],
    const uint8_t rotation_id[16],
    uint64_t candidate_generation,
    const uint8_t rotation_hash[32],
    uint8_t output_key[32]);

TlsIdentityPackageStatus unwrapTlsIdentityCredential(
    const TlsIdentityWrappedCredential &wrapped,
    const uint8_t board_identity_private_key[32],
    TlsIdentityCredential &output);

} // namespace production
} // namespace rangelink
