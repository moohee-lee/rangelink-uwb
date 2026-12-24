#include "test_support.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/tls_identity_credential.h"
#include "rangelink_production/tls_identity_package.h"

using namespace rangelink::production;

namespace {

class MemoryTlsCredentialStore final : public TlsIdentityCredentialBlobStore {
public:
    uint8_t slots[2][kTlsIdentityCredentialRecordBytes] = {};
    size_t lengths[2] = {};
    bool corrupt_write = false;

    TlsIdentityCredentialStatus readTlsIdentityCredentialSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        length = 0;
        if (slot > 1 || output == nullptr) {
            return TlsIdentityCredentialStatus::StorageFailure;
        }
        if (lengths[slot] == 0) return TlsIdentityCredentialStatus::Empty;
        if (capacity < lengths[slot]) {
            return TlsIdentityCredentialStatus::StorageFailure;
        }
        memcpy(output, slots[slot], lengths[slot]);
        length = lengths[slot];
        return TlsIdentityCredentialStatus::Ok;
    }

    TlsIdentityCredentialStatus writeTlsIdentityCredentialSlot(
        uint8_t slot, const uint8_t *input, size_t length) override {
        if (slot > 1 || input == nullptr ||
            length != kTlsIdentityCredentialRecordBytes) {
            return TlsIdentityCredentialStatus::StorageFailure;
        }
        memcpy(slots[slot], input, length);
        lengths[slot] = length;
        if (corrupt_write) slots[slot][200] ^= 0x80U;
        return TlsIdentityCredentialStatus::Ok;
    }

    TlsIdentityCredentialStatus eraseTlsIdentityCredentialSlot(
        uint8_t slot) override {
        if (slot > 1) return TlsIdentityCredentialStatus::StorageFailure;
        CryptoProvider::secureZero(slots[slot], sizeof(slots[slot]));
        lengths[slot] = 0;
        return TlsIdentityCredentialStatus::Ok;
    }
};

bool hashBytes(const uint8_t *value, size_t length, uint8_t output[32]) {
    const ByteSpan span = {value, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

void refreshRecordCrc(uint8_t *record) {
    const uint32_t value = crc32(
        record, kTlsIdentityCredentialRecordBytes - 4U);
    const size_t offset = kTlsIdentityCredentialRecordBytes - 4U;
    record[offset] = static_cast<uint8_t>(value >> 24U);
    record[offset + 1] = static_cast<uint8_t>(value >> 16U);
    record[offset + 2] = static_cast<uint8_t>(value >> 8U);
    record[offset + 3] = static_cast<uint8_t>(value);
}

bool makeCredential(
    uint64_t generation,
    uint8_t seed,
    TlsIdentityCredential &value
) {
    CryptoProvider::secureZero(&value, sizeof(value));
    value.descriptor.generation = generation;
    value.descriptor.not_before_epoch_ms = 1704067200000ULL;
    value.descriptor.not_after_epoch_ms = 1800000000000ULL;
    value.certificate_length = 521;
    value.private_key_length = 121;
    for (size_t index = 0; index < value.certificate_length; ++index) {
        value.certificate_der[index] = static_cast<uint8_t>(seed + index);
    }
    for (size_t index = 0; index < value.private_key_length; ++index) {
        value.private_key_der[index] = static_cast<uint8_t>(seed ^ index);
    }
    if (!hashBytes(
        value.certificate_der, value.certificate_length,
        value.descriptor.certificate_sha256)) return false;
    if (!hashBytes(
        value.private_key_der, value.private_key_length,
        value.descriptor.private_key_sha256)) return false;
    memset(value.descriptor.spki_sha256, seed, 32);
    return true;
}

} // namespace

bool testTlsIdentityCredentialSlotsAndReadback() {
    MemoryTlsCredentialStore store;
    TlsIdentityCredential first = {};
    TlsIdentityCredential second = {};
    alignas(TlsIdentityCredential)
        uint8_t workspace[kTlsIdentityCredentialRecordBytes * 2] = {};

    RL_CHECK(makeCredential(1, 0x31, first));
    RL_CHECK(makeCredential(2, 0x72, second));
    RL_CHECK(tlsIdentityCredentialValid(first));
    RL_CHECK(writeTlsIdentityCredentialWithReadback(
        store, 1, first, workspace, sizeof(workspace)) ==
        TlsIdentityCredentialStatus::Ok);
    TlsIdentityCredential loaded = {};
    RL_CHECK(loadTlsIdentityCredential(
        store, 1, first.descriptor, loaded, workspace,
        sizeof(workspace)) == TlsIdentityCredentialStatus::Ok);
    RL_CHECK(loaded.descriptor.generation == 1);
    RL_CHECK(loaded.certificate_length == first.certificate_length);

    // CRC-valid non-canonical padding must not create multiple encodings of
    // one credential authority record.
    TlsIdentityCredential padding_decoded = {};
    const size_t certificate_base = 8U + 120U + 4U;
    const size_t private_key_base =
        certificate_base + kTlsIdentityCertificateMaximumBytes;
    const size_t padding_offsets[] = {
        certificate_base + first.certificate_length,
        private_key_base + first.private_key_length,
        private_key_base + kTlsIdentityPrivateKeyMaximumBytes,
    };
    for (const size_t padding_offset : padding_offsets) {
        RL_CHECK(encodeTlsIdentityCredential(
            first, workspace, sizeof(workspace)) ==
            TlsIdentityCredentialStatus::Ok);
        workspace[padding_offset] = 0x5AU;
        refreshRecordCrc(workspace);
        RL_CHECK(decodeTlsIdentityCredential(
            workspace, kTlsIdentityCredentialRecordBytes,
            padding_decoded) == TlsIdentityCredentialStatus::InvalidRecord);
    }
    CryptoProvider::secureZero(&padding_decoded, sizeof(padding_decoded));

    store.corrupt_write = true;
    RL_CHECK(writeTlsIdentityCredentialWithReadback(
        store, 0, second, workspace, sizeof(workspace)) ==
        TlsIdentityCredentialStatus::ReadbackFailure);
    store.corrupt_write = false;
    RL_CHECK(writeTlsIdentityCredentialWithReadback(
        store, 0, second, workspace, sizeof(workspace)) ==
        TlsIdentityCredentialStatus::Ok);
    RL_CHECK(loadTlsIdentityCredential(
        store, 0, first.descriptor, loaded, workspace,
        sizeof(workspace)) == TlsIdentityCredentialStatus::DigestMismatch);

    first.certificate_der[0] ^= 1U;
    RL_CHECK(!tlsIdentityCredentialValid(first));
    RL_CHECK(store.eraseTlsIdentityCredentialSlot(1) ==
        TlsIdentityCredentialStatus::Ok);
    size_t length = 99;
    RL_CHECK(store.readTlsIdentityCredentialSlot(
        1, workspace, sizeof(workspace), length) ==
        TlsIdentityCredentialStatus::Empty);
    RL_CHECK(length == 0);
    CryptoProvider::secureZero(&loaded, sizeof(loaded));
    CryptoProvider::secureZero(&first, sizeof(first));
    CryptoProvider::secureZero(&second, sizeof(second));
    return true;
}

bool testTlsIdentityEncryptedPackageBinding() {
    uint8_t board_private[32] = {};
    uint8_t board_public[65] = {};
    uint8_t sender_private[32] = {};
    uint8_t sender_public[65] = {};
    RL_CHECK(CryptoProvider::generateP256KeyPair(
        board_private, board_public) == CryptoStatus::Ok);
    RL_CHECK(CryptoProvider::generateP256KeyPair(
        sender_private, sender_public) == CryptoStatus::Ok);

    TlsIdentityCredential plaintext = {};
    RL_CHECK(makeCredential(2, 0x52, plaintext));
    TlsIdentityWrappedCredential wrapped = {};
    for (size_t index = 0; index < 16; ++index) {
        wrapped.manifest.board_id[index] = static_cast<uint8_t>(0x10U + index);
        wrapped.manifest.rotation_id[index] = static_cast<uint8_t>(0x80U + index);
    }
    wrapped.manifest.from_generation = 1;
    wrapped.manifest.candidate = plaintext.descriptor;
    wrapped.manifest.activation_not_before_epoch_ms = 1704067200000ULL;
    wrapped.manifest.activation_not_after_epoch_ms = 1790000000000ULL;
    memset(wrapped.manifest.rotation_hash, 0xA5,
           sizeof(wrapped.manifest.rotation_hash));
    wrapped.certificate_length = plaintext.certificate_length;
    wrapped.encrypted_private_key_length = plaintext.private_key_length;
    memcpy(wrapped.certificate_der, plaintext.certificate_der,
           plaintext.certificate_length);
    memcpy(wrapped.sender_ephemeral_public_key, sender_public,
           sizeof(sender_public));
    for (size_t index = 0; index < sizeof(wrapped.nonce); ++index) {
        wrapped.nonce[index] = static_cast<uint8_t>(index + 1U);
    }
    uint8_t wrapping_key[32] = {};
    RL_CHECK(deriveTlsIdentityPackageKey(
        sender_private, board_public, wrapped.manifest.board_id,
        wrapped.manifest.rotation_id, 2,
        wrapped.manifest.rotation_hash, wrapping_key) ==
        TlsIdentityPackageStatus::Ok);
    RL_CHECK(CryptoProvider::aes256GcmEncrypt(
        wrapping_key, wrapped.nonce, wrapped.manifest.rotation_hash, 32,
        plaintext.private_key_der, plaintext.private_key_length,
        wrapped.encrypted_private_key, wrapped.authentication_tag) ==
        CryptoStatus::Ok);
    CryptoProvider::secureZero(wrapping_key, sizeof(wrapping_key));

    TlsIdentityCredential unwrapped = {};
    RL_CHECK(unwrapTlsIdentityCredential(
        wrapped, board_private, unwrapped) == TlsIdentityPackageStatus::Ok);
    RL_CHECK(unwrapped.descriptor.generation == 2);
    RL_CHECK(unwrapped.private_key_length == plaintext.private_key_length);
    RL_CHECK(CryptoProvider::constantTimeEqual(
        unwrapped.private_key_der, plaintext.private_key_der,
        plaintext.private_key_length));

    wrapped.authentication_tag[0] ^= 1U;
    RL_CHECK(unwrapTlsIdentityCredential(
        wrapped, board_private, unwrapped) ==
        TlsIdentityPackageStatus::DecryptionFailure);
    wrapped.authentication_tag[0] ^= 1U;
    wrapped.manifest.rotation_id[0] ^= 1U;
    RL_CHECK(unwrapTlsIdentityCredential(
        wrapped, board_private, unwrapped) ==
        TlsIdentityPackageStatus::DecryptionFailure);

    CryptoProvider::secureZero(&unwrapped, sizeof(unwrapped));
    CryptoProvider::secureZero(&plaintext, sizeof(plaintext));
    CryptoProvider::secureZero(&wrapped, sizeof(wrapped));
    CryptoProvider::secureZero(board_private, sizeof(board_private));
    CryptoProvider::secureZero(sender_private, sizeof(sender_private));
    return true;
}
