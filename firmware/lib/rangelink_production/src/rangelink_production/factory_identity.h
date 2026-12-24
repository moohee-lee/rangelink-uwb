#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {

constexpr uint16_t kFactoryIdentitySchemaVersion = 1;
constexpr uint64_t kFactoryIdentityRecordGeneration = 1;
constexpr size_t kFactoryIdentityBindingBytes = 514;
constexpr size_t kFactoryIdentitySignedPayloadBytes = 446;
constexpr size_t kFactoryIdentityWorkspaceBytes =
    kFactoryIdentityBindingBytes * 2;

struct FactoryIdentityBindingV1 {
    uint64_t record_generation;
    uint8_t board_id[16];
    uint8_t efuse_mac[6];
    uint32_t wafer_version_major;
    uint32_t coding_scheme;
    uint8_t chip_identity_sha256[32];
    uint8_t board_identity_spki_sha256[32];
    uint8_t ble_identity_spki_sha256[32];
    uint8_t tls_certificate_sha256[32];
    uint8_t tls_spki_sha256[32];
    uint8_t tls_serial_sha256[32];
    uint8_t pairing_credential_id[16];
    uint8_t flash_encryption_key_sha256[32];
    uint8_t recovery_public_key_sha256[32];
    uint8_t factory_bundle_json_sha256[32];
    uint8_t ceremony_plan_sha256[32];
    uint8_t release_binding_sha256[32];
    uint8_t ledger_event_sha256[32];
    uint8_t authority_signature[kP256RawSignatureBytes];
};

// Independently rebuilt runtime facts. Non-exporting flash-encryption material
// and the offline owner-recovery key are deliberately absent: their digests are
// authenticated by the immutable authority signature, but cannot be honestly
// re-observed by normal runtime code. Hardware-security posture is a separate
// mandatory boot gate before this comparison.
struct FactoryIdentityObservation {
    uint8_t board_id[16];
    uint8_t efuse_mac[6];
    uint32_t wafer_version_major;
    uint32_t coding_scheme;
    uint8_t chip_identity_sha256[32];
    uint8_t board_identity_spki_sha256[32];
    uint8_t ble_identity_spki_sha256[32];
    uint8_t tls_certificate_sha256[32];
    uint8_t tls_spki_sha256[32];
    uint8_t tls_serial_sha256[32];
    uint8_t pairing_credential_id[16];
};

enum class FactoryIdentityStatus : uint8_t {
    Verified = 0,
    InvalidArgument,
    StorageFailure,
    LengthMismatch,
    BadMagic,
    UnsupportedSchema,
    CrcMismatch,
    InvalidField,
    InvalidSignature,
    DivergentMirrors,
    HardwareIdentityMismatch,
    ResourceLimit,
};

class FactoryIdentityBlobStore {
public:
    virtual ~FactoryIdentityBlobStore() {}
    virtual bool readFactoryIdentitySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
};

bool computeFactoryChipIdentitySha256(
    const uint8_t efuse_mac[6],
    uint32_t wafer_version_major,
    uint32_t coding_scheme,
    uint8_t output[32]
);

FactoryIdentityStatus encodeFactoryIdentitySignedPayload(
    const FactoryIdentityBindingV1 &binding,
    uint8_t *output,
    size_t capacity
);

FactoryIdentityStatus encodeFactoryIdentityBinding(
    const FactoryIdentityBindingV1 &binding,
    uint8_t *output,
    size_t capacity
);

FactoryIdentityStatus decodeAndVerifyFactoryIdentityBinding(
    const uint8_t *encoded,
    size_t length,
    const uint8_t authority_public_key[kP256PublicKeyBytes],
    FactoryIdentityBindingV1 &output
);

FactoryIdentityStatus verifyFactoryIdentityObservation(
    const FactoryIdentityBindingV1 &binding,
    const FactoryIdentityObservation &observation
);

// Loads the immutable mirrors and authenticates their exact canonical bytes,
// but deliberately performs no runtime hardware comparison.  Platform boot
// code uses this first so it can derive non-exporting observations from the
// already authenticated supply-chain binding, then calls
// verifyFactoryIdentityObservation before granting any runtime authority.
FactoryIdentityStatus loadAndVerifyFactoryIdentityMirrors(
    FactoryIdentityBlobStore &store,
    const uint8_t authority_public_key[kP256PublicKeyBytes],
    uint8_t *workspace,
    size_t workspace_capacity,
    FactoryIdentityBindingV1 &output
);

// Both immutable factory mirrors must exist, verify under the same compiled or
// eFuse-anchored ledger authority, and be byte-identical. Runtime never repairs,
// selects, or rewrites this authority automatically.
FactoryIdentityStatus loadAndVerifyFactoryIdentity(
    FactoryIdentityBlobStore &store,
    const uint8_t authority_public_key[kP256PublicKeyBytes],
    const FactoryIdentityObservation &observation,
    uint8_t *workspace,
    size_t workspace_capacity,
    FactoryIdentityBindingV1 &output
);

} // namespace production
} // namespace rangelink
