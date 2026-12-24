#include "test_support.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/factory_identity.h"
#include "rangelink_production/persistent_state.h"

using namespace rangelink::production;

namespace {

class MemoryFactoryIdentityStore final : public FactoryIdentityBlobStore {
public:
    uint8_t slots[2][kFactoryIdentityBindingBytes] = {};
    size_t lengths[2] = {};
    bool readable[2] = {true, true};

    bool readFactoryIdentitySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        if (slot > 1 || !readable[slot] || capacity < lengths[slot]) return false;
        memcpy(output, slots[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }
};

void fillBytes(uint8_t *value, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        value[index] = static_cast<uint8_t>(seed + index * 17U);
    }
}

FactoryIdentityBindingV1 bindingFixture() {
    FactoryIdentityBindingV1 value = {};
    value.record_generation = kFactoryIdentityRecordGeneration;
    fillBytes(value.board_id, sizeof(value.board_id), 1);
    fillBytes(value.efuse_mac, sizeof(value.efuse_mac), 2);
    value.wafer_version_major = 3;
    value.coding_scheme = 0;
    computeFactoryChipIdentitySha256(
        value.efuse_mac,
        value.wafer_version_major,
        value.coding_scheme,
        value.chip_identity_sha256
    );
    fillBytes(value.board_identity_spki_sha256, 32, 10);
    fillBytes(value.ble_identity_spki_sha256, 32, 11);
    fillBytes(value.tls_certificate_sha256, 32, 12);
    fillBytes(value.tls_spki_sha256, 32, 13);
    fillBytes(value.tls_serial_sha256, 32, 14);
    fillBytes(value.pairing_credential_id, 16, 15);
    fillBytes(value.flash_encryption_key_sha256, 32, 16);
    fillBytes(value.recovery_public_key_sha256, 32, 17);
    fillBytes(value.factory_bundle_json_sha256, 32, 18);
    fillBytes(value.ceremony_plan_sha256, 32, 19);
    fillBytes(value.release_binding_sha256, 32, 20);
    fillBytes(value.ledger_event_sha256, 32, 21);
    return value;
}

FactoryIdentityObservation observationFrom(
    const FactoryIdentityBindingV1 &value
) {
    FactoryIdentityObservation observation = {};
#define RL_COPY_OBS(field) memcpy(observation.field, value.field, sizeof(observation.field))
    RL_COPY_OBS(board_id);
    RL_COPY_OBS(efuse_mac);
    observation.wafer_version_major = value.wafer_version_major;
    observation.coding_scheme = value.coding_scheme;
    RL_COPY_OBS(chip_identity_sha256);
    RL_COPY_OBS(board_identity_spki_sha256);
    RL_COPY_OBS(ble_identity_spki_sha256);
    RL_COPY_OBS(tls_certificate_sha256);
    RL_COPY_OBS(tls_spki_sha256);
    RL_COPY_OBS(tls_serial_sha256);
    RL_COPY_OBS(pairing_credential_id);
#undef RL_COPY_OBS
    return observation;
}

bool signAndEncode(
    FactoryIdentityBindingV1 &value,
    const uint8_t private_key[kP256PrivateKeyBytes],
    uint8_t output[kFactoryIdentityBindingBytes]
) {
    uint8_t payload[kFactoryIdentitySignedPayloadBytes] = {};
    if (encodeFactoryIdentitySignedPayload(value, payload, sizeof(payload)) !=
        FactoryIdentityStatus::Verified) return false;
    static const uint8_t domain[] =
        "RangeLink-v2/factory-identity-binding-signature-v1\0";
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1},
        {payload, sizeof(payload)},
    };
    const bool signed_ok = CryptoProvider::p256SignRawLowS(
        private_key,
        parts,
        sizeof(parts) / sizeof(parts[0]),
        value.authority_signature
    ) == CryptoStatus::Ok;
    CryptoProvider::secureZero(payload, sizeof(payload));
    return signed_ok && encodeFactoryIdentityBinding(
        value, output, kFactoryIdentityBindingBytes
    ) == FactoryIdentityStatus::Verified;
}

} // namespace

bool testFactoryIdentityMirroredBindingAndCloneRejection() {
    uint8_t private_key[kP256PrivateKeyBytes] = {};
    uint8_t public_key[kP256PublicKeyBytes] = {};
    RL_CHECK_EQ(
        CryptoProvider::generateP256KeyPair(private_key, public_key),
        CryptoStatus::Ok
    );
    FactoryIdentityBindingV1 expected = bindingFixture();
    MemoryFactoryIdentityStore store;
    RL_CHECK(signAndEncode(expected, private_key, store.slots[0]));
    memcpy(store.slots[1], store.slots[0], kFactoryIdentityBindingBytes);
    store.lengths[0] = kFactoryIdentityBindingBytes;
    store.lengths[1] = kFactoryIdentityBindingBytes;
    FactoryIdentityObservation observation = observationFrom(expected);
    uint8_t workspace[kFactoryIdentityWorkspaceBytes] = {};
    FactoryIdentityBindingV1 loaded = {};
    RL_CHECK_EQ(
        loadAndVerifyFactoryIdentity(
            store,
            public_key,
            observation,
            workspace,
            sizeof(workspace),
            loaded
        ),
        FactoryIdentityStatus::Verified
    );
    RL_CHECK(CryptoProvider::constantTimeEqual(
        loaded.ledger_event_sha256, expected.ledger_event_sha256, 32
    ));
    for (uint8_t byte : workspace) RL_CHECK_EQ(byte, 0);

    observation.efuse_mac[0] ^= 1U;
    computeFactoryChipIdentitySha256(
        observation.efuse_mac,
        observation.wafer_version_major,
        observation.coding_scheme,
        observation.chip_identity_sha256
    );
    RL_CHECK_EQ(
        loadAndVerifyFactoryIdentity(
            store, public_key, observation, workspace, sizeof(workspace), loaded
        ),
        FactoryIdentityStatus::HardwareIdentityMismatch
    );

    observation = observationFrom(expected);
    store.slots[1][100] ^= 1U;
    RL_CHECK_EQ(
        loadAndVerifyFactoryIdentity(
            store, public_key, observation, workspace, sizeof(workspace), loaded
        ),
        FactoryIdentityStatus::CrcMismatch
    );
    memcpy(store.slots[1], store.slots[0], kFactoryIdentityBindingBytes);
    store.slots[1][kFactoryIdentitySignedPayloadBytes] ^= 1U;
    const uint32_t checksum = crc32(
        store.slots[1], kFactoryIdentityBindingBytes - sizeof(uint32_t)
    );
    store.slots[1][kFactoryIdentityBindingBytes - 4] =
        static_cast<uint8_t>(checksum >> 24U);
    store.slots[1][kFactoryIdentityBindingBytes - 3] =
        static_cast<uint8_t>(checksum >> 16U);
    store.slots[1][kFactoryIdentityBindingBytes - 2] =
        static_cast<uint8_t>(checksum >> 8U);
    store.slots[1][kFactoryIdentityBindingBytes - 1] =
        static_cast<uint8_t>(checksum);
    RL_CHECK_EQ(
        loadAndVerifyFactoryIdentity(
            store, public_key, observation, workspace, sizeof(workspace), loaded
        ),
        FactoryIdentityStatus::InvalidSignature
    );

    CryptoProvider::secureZero(private_key, sizeof(private_key));
    CryptoProvider::secureZero(&expected, sizeof(expected));
    CryptoProvider::secureZero(&loaded, sizeof(loaded));
    return true;
}
