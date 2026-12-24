#include "rangelink_production/factory_identity.h"

#include <string.h>

#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kMagic[4] = {'F', 'I', 'B', '1'};
constexpr uint8_t kChipIdentityDomain[] =
    "RangeLink-v2/chip-identity-v1\0";
constexpr uint8_t kSignatureDomain[] =
    "RangeLink-v2/factory-identity-binding-signature-v1\0";

bool nonzero(const uint8_t *value, size_t length) {
    if (value == nullptr || length == 0) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= value[index];
    return aggregate != 0;
}

void writeU16(uint8_t *output, uint16_t value) {
    output[0] = static_cast<uint8_t>(value >> 8U);
    output[1] = static_cast<uint8_t>(value);
}

void writeU32(uint8_t *output, uint32_t value) {
    for (size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<uint8_t>(value >> (24U - index * 8U));
    }
}

void writeU64(uint8_t *output, uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
    }
}

uint16_t readU16(const uint8_t *input) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(input[0]) << 8U) | input[1]
    );
}

uint32_t readU32(const uint8_t *input) {
    uint32_t value = 0;
    for (size_t index = 0; index < 4; ++index) {
        value = (value << 8U) | input[index];
    }
    return value;
}

uint64_t readU64(const uint8_t *input) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) {
        value = (value << 8U) | input[index];
    }
    return value;
}

bool fieldsValid(const FactoryIdentityBindingV1 &binding) {
    uint8_t expected_chip[32] = {};
    const bool chip_ok = computeFactoryChipIdentitySha256(
        binding.efuse_mac,
        binding.wafer_version_major,
        binding.coding_scheme,
        expected_chip
    );
    const bool exact_chip = chip_ok && CryptoProvider::constantTimeEqual(
        expected_chip, binding.chip_identity_sha256, sizeof(expected_chip)
    );
    CryptoProvider::secureZero(expected_chip, sizeof(expected_chip));
    return binding.record_generation == kFactoryIdentityRecordGeneration &&
        binding.wafer_version_major >= 3 && binding.coding_scheme == 0 &&
        nonzero(binding.board_id, sizeof(binding.board_id)) &&
        nonzero(binding.efuse_mac, sizeof(binding.efuse_mac)) && exact_chip &&
        nonzero(binding.board_identity_spki_sha256, 32) &&
        nonzero(binding.ble_identity_spki_sha256, 32) &&
        nonzero(binding.tls_certificate_sha256, 32) &&
        nonzero(binding.tls_spki_sha256, 32) &&
        nonzero(binding.tls_serial_sha256, 32) &&
        nonzero(binding.pairing_credential_id, 16) &&
        nonzero(binding.flash_encryption_key_sha256, 32) &&
        nonzero(binding.recovery_public_key_sha256, 32) &&
        nonzero(binding.factory_bundle_json_sha256, 32) &&
        nonzero(binding.ceremony_plan_sha256, 32) &&
        nonzero(binding.release_binding_sha256, 32) &&
        nonzero(binding.ledger_event_sha256, 32);
}

FactoryIdentityStatus writeSignedPayload(
    const FactoryIdentityBindingV1 &binding,
    uint8_t *output,
    size_t capacity
) {
    if (output == nullptr) return FactoryIdentityStatus::InvalidArgument;
    if (capacity < kFactoryIdentitySignedPayloadBytes) {
        return FactoryIdentityStatus::ResourceLimit;
    }
    if (!fieldsValid(binding)) return FactoryIdentityStatus::InvalidField;
    size_t offset = 0;
    memcpy(output + offset, kMagic, sizeof(kMagic)); offset += sizeof(kMagic);
    writeU16(output + offset, kFactoryIdentitySchemaVersion); offset += 2;
    writeU16(output + offset, static_cast<uint16_t>(kFactoryIdentityBindingBytes)); offset += 2;
    writeU64(output + offset, binding.record_generation); offset += 8;
#define RL_FACTORY_COPY_FIELD(field) \
    do { memcpy(output + offset, binding.field, sizeof(binding.field)); offset += sizeof(binding.field); } while (false)
    RL_FACTORY_COPY_FIELD(board_id);
    RL_FACTORY_COPY_FIELD(efuse_mac);
    writeU32(output + offset, binding.wafer_version_major); offset += 4;
    writeU32(output + offset, binding.coding_scheme); offset += 4;
    RL_FACTORY_COPY_FIELD(chip_identity_sha256);
    RL_FACTORY_COPY_FIELD(board_identity_spki_sha256);
    RL_FACTORY_COPY_FIELD(ble_identity_spki_sha256);
    RL_FACTORY_COPY_FIELD(tls_certificate_sha256);
    RL_FACTORY_COPY_FIELD(tls_spki_sha256);
    RL_FACTORY_COPY_FIELD(tls_serial_sha256);
    RL_FACTORY_COPY_FIELD(pairing_credential_id);
    RL_FACTORY_COPY_FIELD(flash_encryption_key_sha256);
    RL_FACTORY_COPY_FIELD(recovery_public_key_sha256);
    RL_FACTORY_COPY_FIELD(factory_bundle_json_sha256);
    RL_FACTORY_COPY_FIELD(ceremony_plan_sha256);
    RL_FACTORY_COPY_FIELD(release_binding_sha256);
    RL_FACTORY_COPY_FIELD(ledger_event_sha256);
#undef RL_FACTORY_COPY_FIELD
    return offset == kFactoryIdentitySignedPayloadBytes
        ? FactoryIdentityStatus::Verified
        : FactoryIdentityStatus::InvalidField;
}

void decodePayload(
    const uint8_t *input,
    FactoryIdentityBindingV1 &output
) {
    memset(&output, 0, sizeof(output));
    size_t offset = 8;
    output.record_generation = readU64(input + offset); offset += 8;
#define RL_FACTORY_READ_FIELD(field) \
    do { memcpy(output.field, input + offset, sizeof(output.field)); offset += sizeof(output.field); } while (false)
    RL_FACTORY_READ_FIELD(board_id);
    RL_FACTORY_READ_FIELD(efuse_mac);
    output.wafer_version_major = readU32(input + offset); offset += 4;
    output.coding_scheme = readU32(input + offset); offset += 4;
    RL_FACTORY_READ_FIELD(chip_identity_sha256);
    RL_FACTORY_READ_FIELD(board_identity_spki_sha256);
    RL_FACTORY_READ_FIELD(ble_identity_spki_sha256);
    RL_FACTORY_READ_FIELD(tls_certificate_sha256);
    RL_FACTORY_READ_FIELD(tls_spki_sha256);
    RL_FACTORY_READ_FIELD(tls_serial_sha256);
    RL_FACTORY_READ_FIELD(pairing_credential_id);
    RL_FACTORY_READ_FIELD(flash_encryption_key_sha256);
    RL_FACTORY_READ_FIELD(recovery_public_key_sha256);
    RL_FACTORY_READ_FIELD(factory_bundle_json_sha256);
    RL_FACTORY_READ_FIELD(ceremony_plan_sha256);
    RL_FACTORY_READ_FIELD(release_binding_sha256);
    RL_FACTORY_READ_FIELD(ledger_event_sha256);
#undef RL_FACTORY_READ_FIELD
    memcpy(
        output.authority_signature,
        input + kFactoryIdentitySignedPayloadBytes,
        sizeof(output.authority_signature)
    );
}

bool exact(const uint8_t *left, const uint8_t *right, size_t length) {
    return CryptoProvider::constantTimeEqual(left, right, length);
}

} // namespace

bool computeFactoryChipIdentitySha256(
    const uint8_t efuse_mac[6],
    uint32_t wafer_version_major,
    uint32_t coding_scheme,
    uint8_t output[32]
) {
    if (efuse_mac == nullptr || output == nullptr) return false;
    uint8_t wafer[4] = {};
    uint8_t coding[4] = {};
    writeU32(wafer, wafer_version_major);
    writeU32(coding, coding_scheme);
    const ByteSpan parts[] = {
        {kChipIdentityDomain, sizeof(kChipIdentityDomain) - 1},
        {efuse_mac, 6},
        {wafer, sizeof(wafer)},
        {coding, sizeof(coding)},
    };
    const bool ok = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]), output
    ) == CryptoStatus::Ok;
    CryptoProvider::secureZero(wafer, sizeof(wafer));
    CryptoProvider::secureZero(coding, sizeof(coding));
    return ok;
}

FactoryIdentityStatus encodeFactoryIdentitySignedPayload(
    const FactoryIdentityBindingV1 &binding,
    uint8_t *output,
    size_t capacity
) {
    return writeSignedPayload(binding, output, capacity);
}

FactoryIdentityStatus encodeFactoryIdentityBinding(
    const FactoryIdentityBindingV1 &binding,
    uint8_t *output,
    size_t capacity
) {
    if (output == nullptr) return FactoryIdentityStatus::InvalidArgument;
    if (capacity < kFactoryIdentityBindingBytes) {
        return FactoryIdentityStatus::ResourceLimit;
    }
    if (!nonzero(binding.authority_signature, sizeof(binding.authority_signature))) {
        return FactoryIdentityStatus::InvalidSignature;
    }
    const FactoryIdentityStatus payload = writeSignedPayload(
        binding, output, capacity
    );
    if (payload != FactoryIdentityStatus::Verified) return payload;
    memcpy(
        output + kFactoryIdentitySignedPayloadBytes,
        binding.authority_signature,
        sizeof(binding.authority_signature)
    );
    const uint32_t checksum = crc32(
        output, kFactoryIdentityBindingBytes - sizeof(uint32_t)
    );
    writeU32(
        output + kFactoryIdentityBindingBytes - sizeof(uint32_t), checksum
    );
    return FactoryIdentityStatus::Verified;
}

FactoryIdentityStatus decodeAndVerifyFactoryIdentityBinding(
    const uint8_t *encoded,
    size_t length,
    const uint8_t authority_public_key[kP256PublicKeyBytes],
    FactoryIdentityBindingV1 &output
) {
    memset(&output, 0, sizeof(output));
    if (encoded == nullptr || authority_public_key == nullptr) {
        return FactoryIdentityStatus::InvalidArgument;
    }
    if (length != kFactoryIdentityBindingBytes) {
        return FactoryIdentityStatus::LengthMismatch;
    }
    if (memcmp(encoded, kMagic, sizeof(kMagic)) != 0) {
        return FactoryIdentityStatus::BadMagic;
    }
    if (readU16(encoded + 4) != kFactoryIdentitySchemaVersion) {
        return FactoryIdentityStatus::UnsupportedSchema;
    }
    if (readU16(encoded + 6) != kFactoryIdentityBindingBytes) {
        return FactoryIdentityStatus::LengthMismatch;
    }
    const uint32_t expected = readU32(
        encoded + kFactoryIdentityBindingBytes - sizeof(uint32_t)
    );
    if (crc32(encoded, kFactoryIdentityBindingBytes - sizeof(uint32_t)) != expected) {
        return FactoryIdentityStatus::CrcMismatch;
    }
    decodePayload(encoded, output);
    if (!fieldsValid(output)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return FactoryIdentityStatus::InvalidField;
    }
    const ByteSpan preimage[] = {
        {kSignatureDomain, sizeof(kSignatureDomain) - 1},
        {encoded, kFactoryIdentitySignedPayloadBytes},
    };
    if (CryptoProvider::p256VerifyRawLowS(
            authority_public_key,
            preimage,
            sizeof(preimage) / sizeof(preimage[0]),
            output.authority_signature
        ) != CryptoStatus::Ok) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return FactoryIdentityStatus::InvalidSignature;
    }
    uint8_t canonical[kFactoryIdentityBindingBytes] = {};
    const FactoryIdentityStatus encoded_status = encodeFactoryIdentityBinding(
        output, canonical, sizeof(canonical)
    );
    const bool canonical_exact = encoded_status == FactoryIdentityStatus::Verified &&
        exact(canonical, encoded, sizeof(canonical));
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (!canonical_exact) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return FactoryIdentityStatus::InvalidField;
    }
    return FactoryIdentityStatus::Verified;
}

FactoryIdentityStatus verifyFactoryIdentityObservation(
    const FactoryIdentityBindingV1 &binding,
    const FactoryIdentityObservation &observation
) {
    uint8_t observed_chip[32] = {};
    const bool chip_computed = computeFactoryChipIdentitySha256(
        observation.efuse_mac,
        observation.wafer_version_major,
        observation.coding_scheme,
        observed_chip
    );
    const bool match = chip_computed &&
        exact(observed_chip, observation.chip_identity_sha256, 32) &&
        exact(binding.board_id, observation.board_id, 16) &&
        exact(binding.efuse_mac, observation.efuse_mac, 6) &&
        binding.wafer_version_major == observation.wafer_version_major &&
        binding.coding_scheme == observation.coding_scheme &&
        exact(binding.chip_identity_sha256, observation.chip_identity_sha256, 32) &&
        exact(binding.board_identity_spki_sha256,
            observation.board_identity_spki_sha256, 32) &&
        exact(binding.ble_identity_spki_sha256,
            observation.ble_identity_spki_sha256, 32) &&
        exact(binding.tls_certificate_sha256,
            observation.tls_certificate_sha256, 32) &&
        exact(binding.tls_spki_sha256, observation.tls_spki_sha256, 32) &&
        exact(binding.tls_serial_sha256, observation.tls_serial_sha256, 32) &&
        exact(binding.pairing_credential_id,
            observation.pairing_credential_id, 16);
    CryptoProvider::secureZero(observed_chip, sizeof(observed_chip));
    return match ? FactoryIdentityStatus::Verified
                 : FactoryIdentityStatus::HardwareIdentityMismatch;
}

FactoryIdentityStatus loadAndVerifyFactoryIdentity(
    FactoryIdentityBlobStore &store,
    const uint8_t authority_public_key[kP256PublicKeyBytes],
    const FactoryIdentityObservation &observation,
    uint8_t *workspace,
    size_t workspace_capacity,
    FactoryIdentityBindingV1 &output
) {
    const FactoryIdentityStatus loaded = loadAndVerifyFactoryIdentityMirrors(
        store, authority_public_key, workspace, workspace_capacity, output
    );
    if (loaded != FactoryIdentityStatus::Verified) return loaded;
    const FactoryIdentityStatus observed = verifyFactoryIdentityObservation(
        output, observation
    );
    if (observed != FactoryIdentityStatus::Verified) {
        CryptoProvider::secureZero(&output, sizeof(output));
    }
    return observed;
}

FactoryIdentityStatus loadAndVerifyFactoryIdentityMirrors(
    FactoryIdentityBlobStore &store,
    const uint8_t authority_public_key[kP256PublicKeyBytes],
    uint8_t *workspace,
    size_t workspace_capacity,
    FactoryIdentityBindingV1 &output
) {
    memset(&output, 0, sizeof(output));
    if (authority_public_key == nullptr || workspace == nullptr) {
        return FactoryIdentityStatus::InvalidArgument;
    }
    if (workspace_capacity < kFactoryIdentityWorkspaceBytes) {
        return FactoryIdentityStatus::ResourceLimit;
    }
    uint8_t *first = workspace;
    uint8_t *second = workspace + kFactoryIdentityBindingBytes;
    size_t first_length = 0;
    size_t second_length = 0;
    const bool first_read = store.readFactoryIdentitySlot(
        0, first, kFactoryIdentityBindingBytes, first_length
    );
    const bool second_read = store.readFactoryIdentitySlot(
        1, second, kFactoryIdentityBindingBytes, second_length
    );
    FactoryIdentityStatus status = FactoryIdentityStatus::StorageFailure;
    FactoryIdentityBindingV1 second_binding = {};
    if (first_read && second_read) {
        if (first_length != kFactoryIdentityBindingBytes ||
            second_length != kFactoryIdentityBindingBytes) {
            status = FactoryIdentityStatus::LengthMismatch;
        } else {
            const FactoryIdentityStatus first_status =
                decodeAndVerifyFactoryIdentityBinding(
                    first, first_length, authority_public_key, output
                );
            const FactoryIdentityStatus second_status =
                decodeAndVerifyFactoryIdentityBinding(
                    second, second_length, authority_public_key, second_binding
                );
            if (first_status != FactoryIdentityStatus::Verified) {
                status = first_status;
            } else if (second_status != FactoryIdentityStatus::Verified) {
                status = second_status;
            } else if (!exact(first, second, kFactoryIdentityBindingBytes)) {
                status = FactoryIdentityStatus::DivergentMirrors;
            } else {
                status = FactoryIdentityStatus::Verified;
            }
        }
    }
    CryptoProvider::secureZero(&second_binding, sizeof(second_binding));
    CryptoProvider::secureZero(workspace, kFactoryIdentityWorkspaceBytes);
    if (status != FactoryIdentityStatus::Verified) {
        CryptoProvider::secureZero(&output, sizeof(output));
    }
    return status;
}

} // namespace production
} // namespace rangelink
