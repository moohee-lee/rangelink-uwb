#include "rangelink_production/persistent_state.h"

#include <stdlib.h>
#include <string.h>

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_heap_caps.h>
#endif

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kMagic[4] = {'R', 'L', 'N', '2'};
constexpr size_t kHeaderBytes = 40;
constexpr size_t kHeaderCrcOffset = 32;

bool bytesAreZero(const void *value, size_t length) {
    const uint8_t *bytes = static_cast<const uint8_t *>(value);
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate == 0;
}

bool schemaHasDeletedTombstoneFlag(uint16_t schema_version) {
    return schema_version == kPersistentSchemaVersionV4;
}

bool schemaHasLanOperationCache(uint16_t schema_version) {
    return schema_version == kPersistentSchemaVersionV4;
}

bool supportedLegacySchema(uint16_t schema_version) {
    return schema_version == kPersistentSchemaVersionV3 ||
        schema_version == kPersistentSchemaVersionV4;
}

StateCodecStatus hashEncodedImage(
    const uint8_t *image,
    size_t length,
    uint8_t digest[32]
) {
    if (image == nullptr || digest == nullptr || length == 0) {
        return StateCodecStatus::InvalidArgument;
    }
    const ByteSpan span = {image, length};
    return CryptoProvider::sha256(&span, 1, digest) == CryptoStatus::Ok
        ? StateCodecStatus::Ok
        : StateCodecStatus::HashFailure;
}

bool slotFailureBlocksFallback(StateCodecStatus status) {
    switch (status) {
        case StateCodecStatus::Ok:
        case StateCodecStatus::Empty:
        case StateCodecStatus::TooShort:
        case StateCodecStatus::BadMagic:
        case StateCodecStatus::LengthMismatch:
        case StateCodecStatus::CrcMismatch:
        case StateCodecStatus::InvalidField:
            return false;
        default:
            // I/O/resource/hash failures leave the slot's contents unknown.
            // UnsupportedSchema may be a newer authoritative image.  Neither
            // case may silently fall back to an older credential/replay root.
            return true;
    }
}

class ScopedSecretWipe {
public:
    ScopedSecretWipe(void *bytes, size_t length)
        : bytes_(bytes), length_(length) {}
    ~ScopedSecretWipe() { CryptoProvider::secureZero(bytes_, length_); }
    ScopedSecretWipe(const ScopedSecretWipe &) = delete;
    ScopedSecretWipe &operator=(const ScopedSecretWipe &) = delete;

private:
    void *bytes_;
    size_t length_;
};

class Encoder {
public:
    Encoder(uint8_t *output, size_t capacity)
        : output_(output), capacity_(capacity), position_(0), ok_(output != nullptr) {}

    void u8(uint8_t value) { bytes(&value, 1); }
    void boolean(bool value) { u8(value ? 1U : 0U); }
    void u16(uint16_t value) {
        uint8_t encoded[2];
        writeLe16(encoded, value);
        bytes(encoded, sizeof(encoded));
    }
    void u32(uint32_t value) {
        uint8_t encoded[4];
        writeLe32(encoded, value);
        bytes(encoded, sizeof(encoded));
    }
    void u64(uint64_t value) {
        uint8_t encoded[8];
        writeLe64(encoded, value);
        bytes(encoded, sizeof(encoded));
    }
    void bytes(const void *value, size_t length) {
        if (!ok_ || value == nullptr || length > capacity_ - position_) {
            ok_ = false;
            return;
        }
        memcpy(output_ + position_, value, length);
        position_ += length;
    }
    bool ok() const { return ok_; }
    size_t size() const { return position_; }

private:
    uint8_t *output_;
    size_t capacity_;
    size_t position_;
    bool ok_;
};

class Decoder {
public:
    Decoder(const uint8_t *input, size_t length)
        : input_(input), length_(length), position_(0), ok_(input != nullptr) {}

    uint8_t u8() {
        uint8_t value = 0;
        bytes(&value, 1);
        return value;
    }
    bool boolean() {
        const uint8_t value = u8();
        if (value > 1U) ok_ = false;
        return value == 1U;
    }
    uint16_t u16() {
        uint8_t encoded[2] = {};
        bytes(encoded, sizeof(encoded));
        return readLe16(encoded);
    }
    uint32_t u32() {
        uint8_t encoded[4] = {};
        bytes(encoded, sizeof(encoded));
        return readLe32(encoded);
    }
    uint64_t u64() {
        uint8_t encoded[8] = {};
        bytes(encoded, sizeof(encoded));
        return readLe64(encoded);
    }
    void bytes(void *output, size_t length) {
        if (!ok_ || output == nullptr || length > length_ - position_) {
            ok_ = false;
            return;
        }
        memcpy(output, input_ + position_, length);
        position_ += length;
    }
    bool ok() const { return ok_; }
    bool finished() const { return ok_ && position_ == length_; }

private:
    const uint8_t *input_;
    size_t length_;
    size_t position_;
    bool ok_;
};

void encodeRegistration(Encoder &encoder, const PersistentRegistration &record) {
    encoder.boolean(record.occupied);
    encoder.boolean(record.tombstone);
    encoder.boolean(record.deleted);
    encoder.u8(static_cast<uint8_t>(record.state));
    encoder.bytes(record.device_id.bytes, sizeof(record.device_id.bytes));
    encoder.bytes(record.active_request_id.bytes, sizeof(record.active_request_id.bytes));
    encoder.bytes(record.registration_id.bytes, sizeof(record.registration_id.bytes));
    encoder.bytes(record.identity_fingerprint.bytes, sizeof(record.identity_fingerprint.bytes));
    encoder.bytes(record.identity_public_key, sizeof(record.identity_public_key));
    encoder.bytes(record.alias.bytes, sizeof(record.alias.bytes));
    encoder.u8(record.alias.byte_length);
    encoder.u8(record.alias.scalar_count);
    encoder.boolean(record.alias.nfc_asserted);
    encoder.u64(record.status_generation);
    encoder.u32(record.credential_generation);
    encoder.u32(record.policy_revision);
    encoder.u32(record.threshold_mm);
    encoder.bytes(record.capability_digest, sizeof(record.capability_digest));
    encoder.u64(record.updated_at_ms);
    encoder.u64(record.pending_expires_at_ms);
    encoder.u64(record.last_seen_ms);
}

void decodeRegistration(
    Decoder &decoder,
    PersistentRegistration &record,
    bool schema_has_deleted_flag
) {
    record.occupied = decoder.boolean();
    record.tombstone = decoder.boolean();
    record.deleted = schema_has_deleted_flag ? decoder.boolean() : false;
    record.state = static_cast<PersistentRegistrationState>(decoder.u8());
    decoder.bytes(record.device_id.bytes, sizeof(record.device_id.bytes));
    decoder.bytes(record.active_request_id.bytes, sizeof(record.active_request_id.bytes));
    decoder.bytes(record.registration_id.bytes, sizeof(record.registration_id.bytes));
    decoder.bytes(record.identity_fingerprint.bytes, sizeof(record.identity_fingerprint.bytes));
    decoder.bytes(record.identity_public_key, sizeof(record.identity_public_key));
    decoder.bytes(record.alias.bytes, sizeof(record.alias.bytes));
    record.alias.byte_length = decoder.u8();
    record.alias.scalar_count = decoder.u8();
    record.alias.nfc_asserted = decoder.boolean();
    record.status_generation = decoder.u64();
    record.credential_generation = decoder.u32();
    record.policy_revision = decoder.u32();
    record.threshold_mm = decoder.u32();
    decoder.bytes(record.capability_digest, sizeof(record.capability_digest));
    record.updated_at_ms = decoder.u64();
    record.pending_expires_at_ms = decoder.u64();
    record.last_seen_ms = decoder.u64();
}

void encodeRequestResult(Encoder &encoder, const PersistentRequestResult &entry) {
    encoder.boolean(entry.occupied);
    encoder.bytes(entry.request_id.bytes, sizeof(entry.request_id.bytes));
    encoder.bytes(entry.body_hash, sizeof(entry.body_hash));
    encoder.u16(entry.result_code);
    encoder.u64(entry.result_generation);
    encoder.u8(entry.record_index);
    encoder.bytes(entry.device_id.bytes, sizeof(entry.device_id.bytes));
    encoder.bytes(entry.registration_id.bytes, sizeof(entry.registration_id.bytes));
    encoder.u8(static_cast<uint8_t>(entry.state));
    encoder.u64(entry.status_generation);
    encoder.u32(entry.credential_generation);
    encoder.u64(entry.updated_at_ms);
    encoder.u64(entry.expires_at_ms);
}

void decodeRequestResult(Decoder &decoder, PersistentRequestResult &entry) {
    entry.occupied = decoder.boolean();
    decoder.bytes(entry.request_id.bytes, sizeof(entry.request_id.bytes));
    decoder.bytes(entry.body_hash, sizeof(entry.body_hash));
    entry.result_code = decoder.u16();
    entry.result_generation = decoder.u64();
    entry.record_index = decoder.u8();
    decoder.bytes(entry.device_id.bytes, sizeof(entry.device_id.bytes));
    decoder.bytes(entry.registration_id.bytes, sizeof(entry.registration_id.bytes));
    entry.state = static_cast<PersistentRegistrationState>(decoder.u8());
    entry.status_generation = decoder.u64();
    entry.credential_generation = decoder.u32();
    entry.updated_at_ms = decoder.u64();
    entry.expires_at_ms = decoder.u64();
}

void encodeLanOperationResult(
    Encoder &encoder,
    const PersistentLanOperationResult &entry
) {
    encoder.boolean(entry.occupied);
    encoder.u8(static_cast<uint8_t>(entry.kind));
    encoder.bytes(entry.operation_id.bytes, sizeof(entry.operation_id.bytes));
    encoder.bytes(entry.operation_hash, sizeof(entry.operation_hash));
    encoder.u8(entry.record_index);
    encoder.u8(static_cast<uint8_t>(entry.resulting_state));
    encoder.boolean(entry.resulting_deleted);
    encoder.u64(entry.status_generation);
    encoder.u32(entry.credential_generation);
    encoder.u64(entry.board_revision);
    encoder.u32(entry.policy_revision);
    encoder.u32(entry.threshold_mm);
}

void decodeLanOperationResult(
    Decoder &decoder,
    PersistentLanOperationResult &entry
) {
    entry.occupied = decoder.boolean();
    entry.kind = static_cast<PersistentLanOperationKind>(decoder.u8());
    decoder.bytes(entry.operation_id.bytes, sizeof(entry.operation_id.bytes));
    decoder.bytes(entry.operation_hash, sizeof(entry.operation_hash));
    entry.record_index = decoder.u8();
    entry.resulting_state =
        static_cast<PersistentRegistrationState>(decoder.u8());
    entry.resulting_deleted = decoder.boolean();
    entry.status_generation = decoder.u64();
    entry.credential_generation = decoder.u32();
    entry.board_revision = decoder.u64();
    entry.policy_revision = decoder.u32();
    entry.threshold_mm = decoder.u32();
}

void encodeLanResult(Encoder &encoder, const PersistentLanResult &entry) {
    encoder.boolean(entry.occupied);
    encoder.u64(entry.epoch);
    encoder.u64(entry.sequence);
    encoder.bytes(entry.message_id.bytes, sizeof(entry.message_id.bytes));
    encoder.bytes(entry.canonical_payload_hash, sizeof(entry.canonical_payload_hash));
    encoder.u16(entry.response_kind);
    encoder.u64(entry.result_generation);
}

void decodeLanResult(Decoder &decoder, PersistentLanResult &entry) {
    entry.occupied = decoder.boolean();
    entry.epoch = decoder.u64();
    entry.sequence = decoder.u64();
    decoder.bytes(entry.message_id.bytes, sizeof(entry.message_id.bytes));
    decoder.bytes(entry.canonical_payload_hash, sizeof(entry.canonical_payload_hash));
    entry.response_kind = decoder.u16();
    entry.result_generation = decoder.u64();
}

void encodePairing(Encoder &encoder, const PersistentPairing &pairing) {
    encoder.boolean(pairing.claim_code_provisioned);
    encoder.boolean(pairing.claim_consumed);
    encoder.boolean(pairing.pairing_provisioned);
    encoder.bytes(pairing.claim_code_verifier, sizeof(pairing.claim_code_verifier));
    encoder.u64(pairing.claim_generation);
    encoder.bytes(pairing.claim_credential_id.bytes,
                  sizeof(pairing.claim_credential_id.bytes));
    encoder.bytes(pairing.credential_id.bytes, sizeof(pairing.credential_id.bytes));
    encoder.bytes(pairing.token_verifier, sizeof(pairing.token_verifier));
    encoder.u32(pairing.key_id);
    encoder.u64(pairing.epoch);
    encoder.u64(pairing.credential_generation);
    encoder.u64(pairing.next_receive_sequence);
    encoder.u64(pairing.next_transmit_sequence);
}

void decodePairing(Decoder &decoder, PersistentPairing &pairing) {
    pairing.claim_code_provisioned = decoder.boolean();
    pairing.claim_consumed = decoder.boolean();
    pairing.pairing_provisioned = decoder.boolean();
    decoder.bytes(pairing.claim_code_verifier, sizeof(pairing.claim_code_verifier));
    pairing.claim_generation = decoder.u64();
    decoder.bytes(pairing.claim_credential_id.bytes,
                  sizeof(pairing.claim_credential_id.bytes));
    decoder.bytes(pairing.credential_id.bytes, sizeof(pairing.credential_id.bytes));
    decoder.bytes(pairing.token_verifier, sizeof(pairing.token_verifier));
    pairing.key_id = decoder.u32();
    pairing.epoch = decoder.u64();
    pairing.credential_generation = decoder.u64();
    pairing.next_receive_sequence = decoder.u64();
    pairing.next_transmit_sequence = decoder.u64();
}

void encodeProvisioning(Encoder &encoder, const PersistentProvisioning &provisioning) {
    encoder.boolean(provisioning.board_identity_provisioned);
    encoder.boolean(provisioning.tls_identity_provisioned);
    encoder.boolean(provisioning.ota_key_provisioned);
    encoder.boolean(provisioning.wifi_provisioned);
    encoder.boolean(provisioning.wifi_security2_provisioned);
    encoder.bytes(provisioning.board_id.bytes, sizeof(provisioning.board_id.bytes));
    encoder.bytes(provisioning.board_identity_private_key,
                  sizeof(provisioning.board_identity_private_key));
    encoder.bytes(provisioning.board_identity_public_key,
                  sizeof(provisioning.board_identity_public_key));
    encoder.bytes(provisioning.board_identity_fingerprint,
                  sizeof(provisioning.board_identity_fingerprint));
    encoder.u16(provisioning.tls_certificate_length);
    encoder.u16(provisioning.tls_private_key_length);
    encoder.bytes(provisioning.tls_certificate_der, sizeof(provisioning.tls_certificate_der));
    encoder.bytes(provisioning.tls_private_key_der, sizeof(provisioning.tls_private_key_der));
    encoder.bytes(provisioning.ota_public_key, sizeof(provisioning.ota_public_key));
    encoder.u32(provisioning.minimum_secure_version);
    encoder.u64(provisioning.installed_software_version);
    encoder.boolean(provisioning.ota_pending_confirmation);
    encoder.u8(provisioning.ota_pending_partition);
    encoder.u32(provisioning.ota_pending_secure_version);
    encoder.u64(provisioning.ota_pending_software_version);
    encoder.bytes(provisioning.ota_pending_image_digest,
                  sizeof(provisioning.ota_pending_image_digest));
    encoder.u8(provisioning.wifi_ssid_length);
    encoder.u8(provisioning.wifi_psk_length);
    encoder.u8(provisioning.wifi_security2_salt_length);
    encoder.u16(provisioning.wifi_security2_verifier_length);
    encoder.bytes(provisioning.wifi_ssid, sizeof(provisioning.wifi_ssid));
    encoder.bytes(provisioning.wifi_psk, sizeof(provisioning.wifi_psk));
    encoder.bytes(provisioning.wifi_security2_salt,
                  sizeof(provisioning.wifi_security2_salt));
    encoder.bytes(provisioning.wifi_security2_verifier,
                  sizeof(provisioning.wifi_security2_verifier));
}

void decodeProvisioning(Decoder &decoder, PersistentProvisioning &provisioning) {
    provisioning.board_identity_provisioned = decoder.boolean();
    provisioning.tls_identity_provisioned = decoder.boolean();
    provisioning.ota_key_provisioned = decoder.boolean();
    provisioning.wifi_provisioned = decoder.boolean();
    provisioning.wifi_security2_provisioned = decoder.boolean();
    decoder.bytes(provisioning.board_id.bytes, sizeof(provisioning.board_id.bytes));
    decoder.bytes(provisioning.board_identity_private_key,
                  sizeof(provisioning.board_identity_private_key));
    decoder.bytes(provisioning.board_identity_public_key,
                  sizeof(provisioning.board_identity_public_key));
    decoder.bytes(provisioning.board_identity_fingerprint,
                  sizeof(provisioning.board_identity_fingerprint));
    provisioning.tls_certificate_length = decoder.u16();
    provisioning.tls_private_key_length = decoder.u16();
    decoder.bytes(provisioning.tls_certificate_der, sizeof(provisioning.tls_certificate_der));
    decoder.bytes(provisioning.tls_private_key_der, sizeof(provisioning.tls_private_key_der));
    decoder.bytes(provisioning.ota_public_key, sizeof(provisioning.ota_public_key));
    provisioning.minimum_secure_version = decoder.u32();
    provisioning.installed_software_version = decoder.u64();
    provisioning.ota_pending_confirmation = decoder.boolean();
    provisioning.ota_pending_partition = decoder.u8();
    provisioning.ota_pending_secure_version = decoder.u32();
    provisioning.ota_pending_software_version = decoder.u64();
    decoder.bytes(provisioning.ota_pending_image_digest,
                  sizeof(provisioning.ota_pending_image_digest));
    provisioning.wifi_ssid_length = decoder.u8();
    provisioning.wifi_psk_length = decoder.u8();
    provisioning.wifi_security2_salt_length = decoder.u8();
    provisioning.wifi_security2_verifier_length = decoder.u16();
    decoder.bytes(provisioning.wifi_ssid, sizeof(provisioning.wifi_ssid));
    decoder.bytes(provisioning.wifi_psk, sizeof(provisioning.wifi_psk));
    decoder.bytes(provisioning.wifi_security2_salt,
                  sizeof(provisioning.wifi_security2_salt));
    decoder.bytes(provisioning.wifi_security2_verifier,
                  sizeof(provisioning.wifi_security2_verifier));
}

bool stateFieldsValid(const PersistentState &state) {
    if (state.storage_generation == 0 || state.board_epoch == 0) return false;
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        const PersistentRegistration &record = state.registrations[index];
        if (static_cast<uint8_t>(record.state) >
            static_cast<uint8_t>(PersistentRegistrationState::Revoked)) {
            return false;
        }
        if (!record.occupied) continue;
        if (core::fixedBytesAreZero(record.device_id) ||
            core::fixedBytesAreZero(record.registration_id) ||
            record.status_generation == 0 || record.updated_at_ms == 0) {
            return false;
        }
        if (record.tombstone || record.state == PersistentRegistrationState::Revoked) {
            if (!record.tombstone || record.state != PersistentRegistrationState::Revoked ||
                record.alias.byte_length != 0 || record.alias.scalar_count != 0 ||
                record.alias.nfc_asserted ||
                !bytesAreZero(record.alias.bytes, sizeof(record.alias.bytes)) ||
                !core::fixedBytesAreZero(record.active_request_id) ||
                !core::fixedBytesAreZero(record.identity_fingerprint) ||
                !bytesAreZero(record.identity_public_key, sizeof(record.identity_public_key)) ||
                !bytesAreZero(record.capability_digest,
                              sizeof(record.capability_digest)) ||
                record.pending_expires_at_ms != 0 || record.threshold_mm != 0 ||
                record.credential_generation == 0) {
                return false;
            }
        } else {
            if (record.deleted ||
                record.state == PersistentRegistrationState::Unregistered ||
                core::fixedBytesAreZero(record.active_request_id) ||
                core::fixedBytesAreZero(record.identity_fingerprint) ||
                record.identity_public_key[0] != 0x04U ||
                bytesAreZero(record.capability_digest,
                             sizeof(record.capability_digest)) ||
                core::validateAlias(record.alias) != core::AliasStatus::Valid) {
                return false;
            }
            if (record.state == PersistentRegistrationState::Pending) {
                if (record.credential_generation != 0 ||
                    record.pending_expires_at_ms <= record.updated_at_ms) return false;
            } else {
                if (record.pending_expires_at_ms != 0) return false;
                if (record.state == PersistentRegistrationState::Approved &&
                    record.credential_generation == 0) return false;
                if ((record.state == PersistentRegistrationState::Rejected ||
                     record.state == PersistentRegistrationState::Expired) &&
                    record.credential_generation != 0) return false;
            }
        }
    }
    for (size_t index = 0; index < kPersistentRequestCacheCapacity; ++index) {
        const PersistentRequestResult &entry = state.request_results[index];
        if (!entry.occupied) continue;
        if (core::fixedBytesAreZero(entry.request_id) ||
            bytesAreZero(entry.body_hash, sizeof(entry.body_hash)) ||
            entry.result_code == 0 || entry.result_generation == 0 ||
            entry.record_index >= kPersistentRegistrationCapacity ||
            core::fixedBytesAreZero(entry.device_id) ||
            core::fixedBytesAreZero(entry.registration_id) ||
            entry.state == PersistentRegistrationState::Unregistered ||
            static_cast<uint8_t>(entry.state) >
                static_cast<uint8_t>(PersistentRegistrationState::Revoked) ||
            entry.status_generation == 0 || entry.updated_at_ms == 0) return false;
        if ((entry.state == PersistentRegistrationState::Pending) !=
            (entry.expires_at_ms > entry.updated_at_ms)) return false;
        if ((entry.state == PersistentRegistrationState::Approved ||
             entry.state == PersistentRegistrationState::Revoked) !=
            (entry.credential_generation > 0)) return false;
    }
    for (size_t index = 0;
         index < kPersistentLanOperationCacheCapacity; ++index) {
        const PersistentLanOperationResult &entry =
            state.lan_operation_results[index];
        if (!entry.occupied) continue;
        const uint8_t kind = static_cast<uint8_t>(entry.kind);
        if (kind < static_cast<uint8_t>(
                PersistentLanOperationKind::RegistrationDecision) ||
            kind > static_cast<uint8_t>(PersistentLanOperationKind::ThresholdSet) ||
            core::fixedBytesAreZero(entry.operation_id) ||
            bytesAreZero(entry.operation_hash, sizeof(entry.operation_hash)) ||
            entry.record_index >= kPersistentRegistrationCapacity ||
            entry.resulting_state == PersistentRegistrationState::Unregistered ||
            static_cast<uint8_t>(entry.resulting_state) >
                static_cast<uint8_t>(PersistentRegistrationState::Revoked) ||
            entry.status_generation == 0 || entry.board_revision == 0 ||
            entry.policy_revision == 0) {
            return false;
        }
        if (entry.kind == PersistentLanOperationKind::ThresholdSet &&
            (entry.resulting_deleted ||
             entry.resulting_state != PersistentRegistrationState::Approved ||
             entry.threshold_mm == 0)) {
            return false;
        }
        for (size_t previous = 0; previous < index; ++previous) {
            const PersistentLanOperationResult &other =
                state.lan_operation_results[previous];
            if (other.occupied &&
                core::fixedBytesEqual(other.operation_id,
                                      entry.operation_id)) {
                return false;
            }
        }
    }
    for (size_t index = 0; index < kPersistentLanReplayCacheCapacity; ++index) {
        const PersistentLanResult &entry = state.lan_results[index];
        if (!entry.occupied) continue;
        if (entry.epoch == 0 || entry.sequence == 0 ||
            core::fixedBytesAreZero(entry.message_id) ||
            bytesAreZero(entry.canonical_payload_hash,
                         sizeof(entry.canonical_payload_hash)) ||
            entry.response_kind == 0 || entry.result_generation == 0) {
            return false;
        }
        for (size_t previous = 0; previous < index; ++previous) {
            const PersistentLanResult &other = state.lan_results[previous];
            if (other.occupied && other.epoch == entry.epoch &&
                other.sequence == entry.sequence) {
                return false;
            }
        }
    }
    const PersistentProvisioning &provisioning = state.provisioning;
    if (provisioning.tls_certificate_length > kPersistentTlsCertificateMaximumBytes ||
        provisioning.tls_private_key_length > kPersistentTlsPrivateKeyMaximumBytes ||
        provisioning.wifi_ssid_length > kPersistentWifiSsidMaximumBytes ||
        provisioning.wifi_psk_length > kPersistentWifiPskMaximumBytes ||
        provisioning.wifi_security2_salt_length > kPersistentWifiSecurity2SaltBytes ||
        provisioning.wifi_security2_verifier_length >
            kPersistentWifiSecurity2VerifierBytes) {
        return false;
    }
    if (provisioning.board_identity_provisioned &&
        (core::fixedBytesAreZero(provisioning.board_id) ||
         bytesAreZero(provisioning.board_identity_private_key,
                      sizeof(provisioning.board_identity_private_key)) ||
         provisioning.board_identity_public_key[0] != 0x04U)) {
        return false;
    }
    if (provisioning.tls_identity_provisioned &&
        (provisioning.tls_certificate_length == 0 || provisioning.tls_private_key_length == 0)) {
        return false;
    }
    if (provisioning.ota_key_provisioned && provisioning.ota_public_key[0] != 0x04U) {
        return false;
    }
    if (provisioning.ota_pending_confirmation) {
        if (!provisioning.ota_key_provisioned || provisioning.ota_pending_partition > 1U ||
            provisioning.ota_pending_software_version <=
                provisioning.installed_software_version ||
            provisioning.ota_pending_secure_version < provisioning.minimum_secure_version ||
            bytesAreZero(provisioning.ota_pending_image_digest,
                         sizeof(provisioning.ota_pending_image_digest))) return false;
    } else if (provisioning.ota_pending_partition != 0 ||
               provisioning.ota_pending_secure_version != 0 ||
               provisioning.ota_pending_software_version != 0 ||
               !bytesAreZero(provisioning.ota_pending_image_digest,
                             sizeof(provisioning.ota_pending_image_digest))) {
        return false;
    }
    if (provisioning.wifi_security2_provisioned) {
        if (provisioning.wifi_security2_salt_length !=
                kPersistentWifiSecurity2SaltBytes ||
            provisioning.wifi_security2_verifier_length !=
                kPersistentWifiSecurity2VerifierBytes ||
            bytesAreZero(provisioning.wifi_security2_salt,
                         sizeof(provisioning.wifi_security2_salt)) ||
            bytesAreZero(provisioning.wifi_security2_verifier,
                         sizeof(provisioning.wifi_security2_verifier))) return false;
    } else if (provisioning.wifi_security2_salt_length != 0 ||
               provisioning.wifi_security2_verifier_length != 0 ||
               !bytesAreZero(provisioning.wifi_security2_salt,
                             sizeof(provisioning.wifi_security2_salt)) ||
               !bytesAreZero(provisioning.wifi_security2_verifier,
                             sizeof(provisioning.wifi_security2_verifier))) {
        return false;
    }
    if (provisioning.wifi_provisioned) {
        if (provisioning.wifi_ssid_length == 0) return false;
    } else if (provisioning.wifi_ssid_length != 0 || provisioning.wifi_psk_length != 0 ||
               !bytesAreZero(provisioning.wifi_ssid, sizeof(provisioning.wifi_ssid)) ||
               !bytesAreZero(provisioning.wifi_psk, sizeof(provisioning.wifi_psk))) {
        return false;
    }
    const PersistentPairing &pairing = state.pairing;
    if (!pairing.claim_code_provisioned) {
        if (pairing.claim_consumed || pairing.claim_generation != 0 ||
            !core::fixedBytesAreZero(pairing.claim_credential_id) ||
            !bytesAreZero(pairing.claim_code_verifier,
                          sizeof(pairing.claim_code_verifier))) return false;
    } else {
        if (pairing.claim_generation == 0 ||
            core::fixedBytesAreZero(pairing.claim_credential_id)) return false;
        const bool verifier_is_zero = bytesAreZero(
            pairing.claim_code_verifier, sizeof(pairing.claim_code_verifier)
        );
        if (pairing.claim_consumed != verifier_is_zero) return false;
    }
    if (pairing.pairing_provisioned &&
        (core::fixedBytesAreZero(pairing.credential_id) || pairing.key_id == 0 ||
         bytesAreZero(pairing.token_verifier, sizeof(pairing.token_verifier)) ||
         pairing.epoch == 0 || pairing.credential_generation == 0 ||
         pairing.next_receive_sequence == 0 || pairing.next_transmit_sequence == 0)) {
        return false;
    }
    return true;
}

void encodePayload(Encoder &encoder, const PersistentState &state) {
    encoder.u64(state.board_revision);
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        encodeRegistration(encoder, state.registrations[index]);
    }
    for (size_t index = 0; index < kPersistentRequestCacheCapacity; ++index) {
        encodeRequestResult(encoder, state.request_results[index]);
    }
    for (size_t index = 0;
         index < kPersistentLanOperationCacheCapacity; ++index) {
        encodeLanOperationResult(encoder, state.lan_operation_results[index]);
    }
    for (size_t index = 0; index < kPersistentLanReplayCacheCapacity; ++index) {
        encodeLanResult(encoder, state.lan_results[index]);
    }
    encodePairing(encoder, state.pairing);
    encodeProvisioning(encoder, state.provisioning);
}

void decodePayload(
    Decoder &decoder,
    PersistentState &state,
    uint16_t schema_version
) {
    state.board_revision = decoder.u64();
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        decodeRegistration(
            decoder, state.registrations[index],
            schemaHasDeletedTombstoneFlag(schema_version));
    }
    for (size_t index = 0; index < kPersistentRequestCacheCapacity; ++index) {
        decodeRequestResult(decoder, state.request_results[index]);
    }
    if (schemaHasLanOperationCache(schema_version)) {
        for (size_t index = 0;
             index < kPersistentLanOperationCacheCapacity; ++index) {
            decodeLanOperationResult(decoder, state.lan_operation_results[index]);
        }
    }
    for (size_t index = 0; index < kPersistentLanReplayCacheCapacity; ++index) {
        decodeLanResult(decoder, state.lan_results[index]);
    }
    decodePairing(decoder, state.pairing);
    decodeProvisioning(decoder, state.provisioning);
}

uint32_t imageCrc(const uint8_t *image, size_t length) {
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        const uint8_t byte = index >= kHeaderCrcOffset && index < kHeaderCrcOffset + 4U
            ? 0U
            : image[index];
        crc ^= byte;
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(-(static_cast<int32_t>(crc & 1U)));
            crc = (crc >> 1U) ^ (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~crc;
}

} // namespace

uint32_t crc32(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr && length != 0) return 0;
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        crc ^= bytes[index];
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(-(static_cast<int32_t>(crc & 1U)));
            crc = (crc >> 1U) ^ (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~crc;
}

void clearPersistentState(PersistentState &state) {
    CryptoProvider::secureZero(&state, sizeof(state));
}

void initializeEmptyState(PersistentState &state, uint64_t board_epoch) {
    clearPersistentState(state);
    state.storage_generation = 1;
    state.board_epoch = board_epoch == 0 ? 1 : board_epoch;
}

StateCodecStatus encodePersistentState(
    const PersistentState &state,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    output_length = 0;
    if (output == nullptr) return StateCodecStatus::InvalidArgument;
    if (capacity < kHeaderBytes) return StateCodecStatus::ResourceLimit;
    if (!stateFieldsValid(state)) return StateCodecStatus::InvalidField;
    memset(output, 0, kHeaderBytes);
    memcpy(output, kMagic, sizeof(kMagic));
    writeLe16(output + 4, kPersistentSchemaVersion);
    writeLe16(output + 6, static_cast<uint16_t>(kHeaderBytes));
    writeLe64(output + 16, state.storage_generation);
    writeLe64(output + 24, state.board_epoch);

    Encoder payload(output + kHeaderBytes, capacity - kHeaderBytes);
    encodePayload(payload, state);
    if (!payload.ok()) return StateCodecStatus::ResourceLimit;
    const size_t total_length = kHeaderBytes + payload.size();
    if (total_length > UINT32_MAX) return StateCodecStatus::ResourceLimit;
    writeLe32(output + 8, static_cast<uint32_t>(total_length));
    writeLe32(output + 12, static_cast<uint32_t>(payload.size()));
    writeLe32(output + kHeaderCrcOffset, imageCrc(output, total_length));
    output_length = total_length;
    return StateCodecStatus::Ok;
}

StateCodecStatus decodePersistentState(
    const uint8_t *input,
    size_t length,
    PersistentState &output
) {
    clearPersistentState(output);
    if (input == nullptr) return StateCodecStatus::InvalidArgument;
    if (length == 0) return StateCodecStatus::Empty;
    if (length < kHeaderBytes) return StateCodecStatus::TooShort;
    if (memcmp(input, kMagic, sizeof(kMagic)) != 0) return StateCodecStatus::BadMagic;
    if (readLe16(input + 6) != kHeaderBytes) return StateCodecStatus::LengthMismatch;
    const uint32_t total_length = readLe32(input + 8);
    const uint32_t payload_length = readLe32(input + 12);
    if (total_length != length || payload_length != length - kHeaderBytes ||
        length > kPersistentImageMaximumBytes) {
        return StateCodecStatus::LengthMismatch;
    }
    if (readLe32(input + kHeaderCrcOffset) != imageCrc(input, length)) {
        return StateCodecStatus::CrcMismatch;
    }
    // Only a structurally complete and checksum-valid image can assert a
    // future schema.  A torn/corrupted v4 image whose version bytes happen to
    // look newer must remain an ordinary corrupt slot so its valid peer can be
    // selected.
    const uint16_t schema_version = readLe16(input + 4);
    if (!supportedLegacySchema(schema_version)) {
        return StateCodecStatus::UnsupportedSchema;
    }
    output.storage_generation = readLe64(input + 16);
    output.board_epoch = readLe64(input + 24);
    Decoder payload(input + kHeaderBytes, payload_length);
    decodePayload(payload, output, schema_version);
    if (!payload.finished() || !stateFieldsValid(output)) {
        clearPersistentState(output);
        return StateCodecStatus::InvalidField;
    }
    return StateCodecStatus::Ok;
}

AtomicPersistentStore::ScratchLease::ScratchLease() : owner_(nullptr) {}

AtomicPersistentStore::ScratchLease::ScratchLease(AtomicPersistentStore *owner)
    : owner_(owner) {}

AtomicPersistentStore::ScratchLease::~ScratchLease() { release(); }

AtomicPersistentStore::ScratchLease::ScratchLease(ScratchLease &&other) noexcept
    : owner_(other.owner_.exchange(nullptr, std::memory_order_acq_rel)) {}

AtomicPersistentStore::ScratchLease &
AtomicPersistentStore::ScratchLease::operator=(ScratchLease &&other) noexcept {
    if (this == &other) return *this;
    release();
    owner_.store(other.owner_.exchange(nullptr, std::memory_order_acq_rel),
                 std::memory_order_release);
    return *this;
}

bool AtomicPersistentStore::ScratchLease::valid() const {
    return owner_.load(std::memory_order_acquire) != nullptr;
}

uint8_t *AtomicPersistentStore::ScratchLease::data() const {
    AtomicPersistentStore *owner = owner_.load(std::memory_order_acquire);
    return owner == nullptr ? nullptr : owner->scratch_;
}

size_t AtomicPersistentStore::ScratchLease::capacity() const {
    AtomicPersistentStore *owner = owner_.load(std::memory_order_acquire);
    return owner == nullptr || owner->scratch_ == nullptr
        ? 0U : kPersistentImageMaximumBytes;
}

void AtomicPersistentStore::ScratchLease::release() {
    AtomicPersistentStore *owner = owner_.exchange(
        nullptr, std::memory_order_acq_rel);
    if (owner == nullptr) return;
    owner->releaseScratchLease();
}

AtomicPersistentStore::AtomicPersistentStore()
    : loaded_(false), quarantined_(false),
      scratch_state_(static_cast<uint8_t>(ScratchState::Idle)),
      active_slot_(0), scratch_(nullptr)
#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
      , force_scratch_allocation_failure_for_testing_(false),
      scratch_allocation_count_for_testing_(0),
      scratch_free_count_for_testing_(0),
      last_scratch_free_was_zero_for_testing_(true)
#endif
{}

AtomicPersistentStore::~AtomicPersistentStore() {
    const uint8_t previous = scratch_state_.exchange(
        static_cast<uint8_t>(ScratchState::LeaseReleasePending),
        std::memory_order_acq_rel);
    if (previous == static_cast<uint8_t>(ScratchState::Idle)) {
        destroyScratch();
    }
    // Destroying a store with a live lease/operation is invalid usage. Do not
    // free in that case: leaking at process teardown is safer than turning a
    // concurrent credential wipe into a use-after-free.
}

bool AtomicPersistentStore::ensureScratchAllocated() {
    if (scratch_ != nullptr) return true;
#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    if (force_scratch_allocation_failure_for_testing_) return false;
#endif
#if defined(ARDUINO_ARCH_ESP32)
    scratch_ = static_cast<uint8_t *>(heap_caps_malloc(
        kPersistentImageMaximumBytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
#else
    scratch_ = static_cast<uint8_t *>(malloc(kPersistentImageMaximumBytes));
#endif
    if (scratch_ == nullptr) return false;
    CryptoProvider::secureZero(scratch_, kPersistentImageMaximumBytes);
#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    ++scratch_allocation_count_for_testing_;
#endif
    return true;
}

void AtomicPersistentStore::destroyScratch() {
    if (scratch_ == nullptr) return;
    CryptoProvider::secureZero(scratch_, kPersistentImageMaximumBytes);
#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    uint8_t aggregate = 0;
    for (size_t index = 0; index < kPersistentImageMaximumBytes; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | scratch_[index]);
    }
    last_scratch_free_was_zero_for_testing_ = aggregate == 0;
    ++scratch_free_count_for_testing_;
#endif
#if defined(ARDUINO_ARCH_ESP32)
    heap_caps_free(scratch_);
#else
    free(scratch_);
#endif
    scratch_ = nullptr;
}

bool AtomicPersistentStore::reserveScratchBackingForRuntime() {
    uint8_t expected = static_cast<uint8_t>(ScratchState::Idle);
    if (!scratch_state_.compare_exchange_strong(
            expected, static_cast<uint8_t>(ScratchState::StoreOperation),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return false;
    }
    const bool allocated = ensureScratchAllocated();
    scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                         std::memory_order_release);
    return allocated;
}

AtomicPersistentStore::ScratchLease
AtomicPersistentStore::acquireScratchLease() {
    uint8_t expected = static_cast<uint8_t>(ScratchState::Idle);
    if (!scratch_state_.compare_exchange_strong(
            expected, static_cast<uint8_t>(ScratchState::StoreOperation),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return ScratchLease();
    }
    if (!ensureScratchAllocated()) {
        scratch_state_.store(
            static_cast<uint8_t>(ScratchState::Idle),
            std::memory_order_release);
        return ScratchLease();
    }
    CryptoProvider::secureZero(scratch_, kPersistentImageMaximumBytes);
    scratch_state_.store(
        static_cast<uint8_t>(ScratchState::LeaseOwned),
        std::memory_order_release);
    return ScratchLease(this);
}

PersistentScratchBackingReleaseStatus
AtomicPersistentStore::releaseIdleScratchBackingForOfflineProbe() {
    uint8_t expected = static_cast<uint8_t>(ScratchState::Idle);
    if (!scratch_state_.compare_exchange_strong(
            expected,
            static_cast<uint8_t>(ScratchState::BackingReleaseOperation),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return PersistentScratchBackingReleaseStatus::Busy;
    }
    if (!loaded_ || quarantined_) {
        scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                             std::memory_order_release);
        return PersistentScratchBackingReleaseStatus::InvalidState;
    }
    const bool had_backing = scratch_ != nullptr;
    destroyScratch();
    scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                         std::memory_order_release);
    return had_backing
        ? PersistentScratchBackingReleaseStatus::Released
        : PersistentScratchBackingReleaseStatus::AlreadyReleased;
}

PersistentScratchBackingReleaseStatus
AtomicPersistentStore::releaseIdleScratchBackingForRuntime() {
    return releaseIdleScratchBackingForOfflineProbe();
}

bool AtomicPersistentStore::ownsScratchLease(
    const ScratchLease &lease
) const {
    return lease.owner_.load(std::memory_order_acquire) == this &&
        scratch_state_.load(std::memory_order_acquire) ==
            static_cast<uint8_t>(ScratchState::LeaseOwned);
}

void AtomicPersistentStore::releaseScratchLease() {
    // One exchange is the release linearization point. A lease-scoped store
    // operation either precedes it (and observes LeaseReleasePending on exit)
    // or follows it (and cannot acquire LeaseOwned). There is no two-CAS gap
    // in which the operation can restore LeaseOwned after the token vanished.
    const uint8_t previous = scratch_state_.exchange(
        static_cast<uint8_t>(ScratchState::LeaseReleasePending),
        std::memory_order_acq_rel);
    if (previous == static_cast<uint8_t>(ScratchState::LeaseOwned)) {
        CryptoProvider::secureZero(scratch_, kPersistentImageMaximumBytes);
        scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                             std::memory_order_release);
        return;
    }
    if (previous ==
            static_cast<uint8_t>(ScratchState::LeaseStoreOperation) ||
        previous ==
            static_cast<uint8_t>(ScratchState::LeaseReleasePending)) {
        return;
    }
    // Idle/StoreOperation cannot coexist with a live token. Keep the state
    // fail-closed as release-pending instead of risking a concurrent wipe.
}

void AtomicPersistentStore::completeLeaseStoreOperation() {
    uint8_t expected = static_cast<uint8_t>(ScratchState::LeaseStoreOperation);
    if (scratch_state_.compare_exchange_strong(
            expected, static_cast<uint8_t>(ScratchState::LeaseOwned),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return;
    }
    if (expected == static_cast<uint8_t>(ScratchState::LeaseReleasePending)) {
        CryptoProvider::secureZero(scratch_, kPersistentImageMaximumBytes);
        scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                             std::memory_order_release);
    }
}

StateCodecStatus AtomicPersistentStore::inspectSlot(
    StateBlobStore &store,
    uint8_t slot,
    uint64_t &generation,
    size_t &length,
    uint8_t image_digest[32],
    bool &valid,
    PersistentState &verification_scratch
) {
    ScopedSecretWipe wipe(scratch_, kPersistentImageMaximumBytes);
    clearPersistentState(verification_scratch);
    generation = 0;
    length = 0;
    if (image_digest == nullptr) return StateCodecStatus::InvalidArgument;
    CryptoProvider::secureZero(image_digest, 32);
    valid = false;
    if (!store.readSlot(
            slot, scratch_, kPersistentImageMaximumBytes, length)) {
        return StateCodecStatus::IoFailure;
    }
    if (length == 0) return StateCodecStatus::Empty;
    const StateCodecStatus status = decodePersistentState(
        scratch_, length, verification_scratch);
    if (status == StateCodecStatus::Ok) {
        const StateCodecStatus hashed = hashEncodedImage(
            scratch_, length, image_digest);
        if (hashed == StateCodecStatus::Ok) {
            generation = verification_scratch.storage_generation;
            valid = true;
        } else {
            clearPersistentState(verification_scratch);
            return hashed;
        }
    }
    clearPersistentState(verification_scratch);
    return status;
}

StateCodecStatus AtomicPersistentStore::load(
    StateBlobStore &store,
    PersistentState &output
) {
    uint8_t expected = static_cast<uint8_t>(ScratchState::Idle);
    if (!scratch_state_.compare_exchange_strong(
            expected, static_cast<uint8_t>(ScratchState::StoreOperation),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        clearPersistentState(output);
        return StateCodecStatus::ResourceLimit;
    }
    if (!ensureScratchAllocated()) {
        scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                             std::memory_order_release);
        clearPersistentState(output);
        return StateCodecStatus::ResourceLimit;
    }
    const StateCodecStatus status = loadImpl(store, output);
    scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                         std::memory_order_release);
    return status;
}

StateCodecStatus AtomicPersistentStore::load(
    StateBlobStore &store,
    PersistentState &output,
    ScratchLease &lease
) {
    if (lease.owner_.load(std::memory_order_acquire) != this) {
        clearPersistentState(output);
        return StateCodecStatus::InvalidArgument;
    }
    uint8_t expected = static_cast<uint8_t>(ScratchState::LeaseOwned);
    if (!scratch_state_.compare_exchange_strong(
            expected,
            static_cast<uint8_t>(ScratchState::LeaseStoreOperation),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        clearPersistentState(output);
        return StateCodecStatus::ResourceLimit;
    }
    const StateCodecStatus status = loadImpl(store, output);
    completeLeaseStoreOperation();
    return status;
}

StateCodecStatus AtomicPersistentStore::loadImpl(
    StateBlobStore &store,
    PersistentState &output
) {
    ScopedSecretWipe wipe(scratch_, kPersistentImageMaximumBytes);
    clearPersistentState(output);
    loaded_ = false;
    uint64_t generation_a = 0;
    uint64_t generation_b = 0;
    size_t length_a = 0;
    size_t length_b = 0;
    uint8_t digest_a[32] = {};
    uint8_t digest_b[32] = {};
    bool valid_a = false;
    bool valid_b = false;
    const StateCodecStatus status_a = inspectSlot(
        store, 0, generation_a, length_a, digest_a, valid_a, output);
    const StateCodecStatus status_b = inspectSlot(
        store, 1, generation_b, length_b, digest_b, valid_b, output);

    if (slotFailureBlocksFallback(status_a) ||
        slotFailureBlocksFallback(status_b)) {
        quarantined_ = true;
        CryptoProvider::secureZero(digest_a, sizeof(digest_a));
        CryptoProvider::secureZero(digest_b, sizeof(digest_b));
        return slotFailureBlocksFallback(status_a) ? status_a : status_b;
    }
    if (!valid_a && !valid_b) {
        if (status_a == StateCodecStatus::Empty && status_b == StateCodecStatus::Empty) {
            quarantined_ = false;
            CryptoProvider::secureZero(digest_a, sizeof(digest_a));
            CryptoProvider::secureZero(digest_b, sizeof(digest_b));
            return StateCodecStatus::Empty;
        }
        quarantined_ = true;
        CryptoProvider::secureZero(digest_a, sizeof(digest_a));
        CryptoProvider::secureZero(digest_b, sizeof(digest_b));
        return status_a != StateCodecStatus::Empty ? status_a : status_b;
    }

    if (valid_a && valid_b && generation_a == generation_b &&
        (length_a != length_b ||
         !CryptoProvider::constantTimeEqual(
             digest_a, digest_b, sizeof(digest_a)))) {
        quarantined_ = true;
        CryptoProvider::secureZero(digest_a, sizeof(digest_a));
        CryptoProvider::secureZero(digest_b, sizeof(digest_b));
        return StateCodecStatus::DivergentSlots;
    }

    const uint8_t selected_slot =
        valid_b && (!valid_a || generation_b > generation_a) ? 1U : 0U;
    const uint64_t inspected_generation = selected_slot == 0
        ? generation_a : generation_b;
    const size_t inspected_length = selected_slot == 0 ? length_a : length_b;
    const uint8_t *inspected_digest = selected_slot == 0 ? digest_a : digest_b;
    size_t selected_length = 0;
    if (!store.readSlot(
            selected_slot, scratch_, kPersistentImageMaximumBytes,
            selected_length)) {
        quarantined_ = true;
        CryptoProvider::secureZero(digest_a, sizeof(digest_a));
        CryptoProvider::secureZero(digest_b, sizeof(digest_b));
        return StateCodecStatus::IoFailure;
    }

    uint8_t selected_digest[32] = {};
    StateCodecStatus decoded = StateCodecStatus::ReadbackFailure;
    if (selected_length == inspected_length) {
        const StateCodecStatus hashed = hashEncodedImage(
            scratch_, selected_length, selected_digest);
        if (hashed != StateCodecStatus::Ok) {
            quarantined_ = true;
            CryptoProvider::secureZero(digest_a, sizeof(digest_a));
            CryptoProvider::secureZero(digest_b, sizeof(digest_b));
            CryptoProvider::secureZero(selected_digest, sizeof(selected_digest));
            return hashed;
        }
        if (CryptoProvider::constantTimeEqual(
                inspected_digest, selected_digest,
                sizeof(selected_digest))) {
            decoded = decodePersistentState(
                scratch_, selected_length, output);
            if (decoded == StateCodecStatus::Ok &&
                output.storage_generation != inspected_generation) {
                clearPersistentState(output);
                decoded = StateCodecStatus::ReadbackFailure;
            }
        }
    }
    CryptoProvider::secureZero(digest_a, sizeof(digest_a));
    CryptoProvider::secureZero(digest_b, sizeof(digest_b));
    CryptoProvider::secureZero(selected_digest, sizeof(selected_digest));
    if (decoded != StateCodecStatus::Ok) {
        clearPersistentState(output);
        quarantined_ = true;
        return StateCodecStatus::ReadbackFailure;
    }
    active_slot_ = selected_slot;
    loaded_ = true;
    quarantined_ = false;
    return decoded;
}

StateCodecStatus AtomicPersistentStore::commit(
    StateBlobStore &store,
    PersistentState &state
) {
    uint8_t expected = static_cast<uint8_t>(ScratchState::Idle);
    if (!scratch_state_.compare_exchange_strong(
            expected, static_cast<uint8_t>(ScratchState::StoreOperation),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return StateCodecStatus::ResourceLimit;
    }
    if (!ensureScratchAllocated()) {
        scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                             std::memory_order_release);
        return StateCodecStatus::ResourceLimit;
    }
    const StateCodecStatus status = commitImpl(store, state);
    scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                         std::memory_order_release);
    return status;
}

StateCodecStatus AtomicPersistentStore::commit(
    StateBlobStore &store,
    PersistentState &state,
    ScratchLease &lease
) {
    if (lease.owner_.load(std::memory_order_acquire) != this) {
        return StateCodecStatus::InvalidArgument;
    }
    uint8_t expected = static_cast<uint8_t>(ScratchState::LeaseOwned);
    if (!scratch_state_.compare_exchange_strong(
            expected,
            static_cast<uint8_t>(ScratchState::LeaseStoreOperation),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return StateCodecStatus::ResourceLimit;
    }
    const StateCodecStatus status = commitImpl(store, state);
    completeLeaseStoreOperation();
    return status;
}

StateCodecStatus AtomicPersistentStore::commitImpl(
    StateBlobStore &store,
    PersistentState &state
) {
    ScopedSecretWipe wipe(scratch_, kPersistentImageMaximumBytes);
    if (quarantined_) return StateCodecStatus::Quarantined;
    if (state.storage_generation == UINT64_MAX) return StateCodecStatus::GenerationExhausted;
    const uint64_t previous_generation = state.storage_generation;
    state.storage_generation = previous_generation + 1U;
    size_t length = 0;
    StateCodecStatus status = encodePersistentState(
        state, scratch_, kPersistentImageMaximumBytes, length);
    if (status != StateCodecStatus::Ok) {
        state.storage_generation = previous_generation;
        return status;
    }
    uint8_t expected_digest[32] = {};
    status = hashEncodedImage(scratch_, length, expected_digest);
    if (status != StateCodecStatus::Ok) {
        state.storage_generation = previous_generation;
        CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
        return status;
    }
    const uint8_t target_slot = loaded_ ? static_cast<uint8_t>(active_slot_ ^ 1U) : 0U;
    if (!store.writeSlot(target_slot, scratch_, length)) {
        state.storage_generation = previous_generation;
        loaded_ = false;
        quarantined_ = true;
        CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
        return StateCodecStatus::IoFailure;
    }
    size_t readback_length = 0;
    if (!store.readSlot(
            target_slot, scratch_, kPersistentImageMaximumBytes,
            readback_length)) {
        state.storage_generation = previous_generation;
        loaded_ = false;
        quarantined_ = true;
        CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
        return StateCodecStatus::IoFailure;
    }
    uint8_t readback_digest[32] = {};
    const StateCodecStatus hashed = readback_length == length
        ? hashEncodedImage(scratch_, readback_length, readback_digest)
        : StateCodecStatus::ReadbackFailure;
    const bool matches = hashed == StateCodecStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            expected_digest, readback_digest, sizeof(expected_digest));
    CryptoProvider::secureZero(expected_digest, sizeof(expected_digest));
    CryptoProvider::secureZero(readback_digest, sizeof(readback_digest));
    if (!matches) {
        state.storage_generation = previous_generation;
        loaded_ = false;
        quarantined_ = true;
        if (hashed == StateCodecStatus::HashFailure) return hashed;
        return StateCodecStatus::ReadbackFailure;
    }
    active_slot_ = target_slot;
    loaded_ = true;
    quarantined_ = false;
    return StateCodecStatus::Ok;
}

bool AtomicPersistentStore::loaded() const { return loaded_; }
uint8_t AtomicPersistentStore::activeSlot() const { return active_slot_; }
bool AtomicPersistentStore::quarantined() const { return quarantined_; }

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
void AtomicPersistentStore::forceScratchAllocationFailureForTesting(
    bool enabled
) {
    force_scratch_allocation_failure_for_testing_ = enabled;
}

bool AtomicPersistentStore::scratchBackingAllocatedForTesting() const {
    return scratch_ != nullptr;
}

uint64_t AtomicPersistentStore::scratchAllocationCountForTesting() const {
    return scratch_allocation_count_for_testing_;
}

uint64_t AtomicPersistentStore::scratchFreeCountForTesting() const {
    return scratch_free_count_for_testing_;
}

bool AtomicPersistentStore::lastScratchFreeWasZeroForTesting() const {
    return last_scratch_free_was_zero_for_testing_;
}

bool AtomicPersistentStore::fillIdleScratchBackingForTesting(uint8_t value) {
    uint8_t expected = static_cast<uint8_t>(ScratchState::Idle);
    if (!scratch_state_.compare_exchange_strong(
            expected,
            static_cast<uint8_t>(ScratchState::BackingReleaseOperation),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        return false;
    }
    const bool available = scratch_ != nullptr;
    if (available) {
        memset(scratch_, value, kPersistentImageMaximumBytes);
    }
    scratch_state_.store(static_cast<uint8_t>(ScratchState::Idle),
                         std::memory_order_release);
    return available;
}
#endif

} // namespace production
} // namespace rangelink
