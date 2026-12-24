#include "test_support.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/tls_identity_runtime.h"

using namespace rangelink::production;

namespace {

class RuntimeStore final : public TlsIdentityRotationBlobStore,
                           public TlsIdentityCredentialBlobStore {
public:
    uint8_t rotations[2][kTlsIdentityRotationRecordBytes] = {};
    size_t rotation_lengths[2] = {};
    uint8_t credentials[2][kTlsIdentityCredentialRecordBytes] = {};
    size_t credential_lengths[2] = {};
    unsigned rotation_writes_until_failure = 0;
    unsigned credential_erases_until_failure = 0;

    TlsIdentityRotationStorageStatus readTlsIdentityRotationSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        length = 0;
        if (slot > 1 || output == nullptr ||
            capacity < rotation_lengths[slot]) {
            return TlsIdentityRotationStorageStatus::IoFailure;
        }
        if (rotation_lengths[slot] == 0) {
            return TlsIdentityRotationStorageStatus::Empty;
        }
        memcpy(output, rotations[slot], rotation_lengths[slot]);
        length = rotation_lengths[slot];
        return TlsIdentityRotationStorageStatus::Ok;
    }

    TlsIdentityRotationStorageStatus writeTlsIdentityRotationSlot(
        uint8_t slot, const uint8_t *input, size_t length) override {
        if (rotation_writes_until_failure != 0 &&
            --rotation_writes_until_failure == 0) {
            return TlsIdentityRotationStorageStatus::IoFailure;
        }
        if (slot > 1 || input == nullptr ||
            length != kTlsIdentityRotationRecordBytes) {
            return TlsIdentityRotationStorageStatus::IoFailure;
        }
        memcpy(rotations[slot], input, length);
        rotation_lengths[slot] = length;
        return TlsIdentityRotationStorageStatus::Ok;
    }

    TlsIdentityCredentialStatus readTlsIdentityCredentialSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        length = 0;
        if (slot > 1 || output == nullptr ||
            capacity < credential_lengths[slot]) {
            return TlsIdentityCredentialStatus::StorageFailure;
        }
        if (credential_lengths[slot] == 0) {
            return TlsIdentityCredentialStatus::Empty;
        }
        memcpy(output, credentials[slot], credential_lengths[slot]);
        length = credential_lengths[slot];
        return TlsIdentityCredentialStatus::Ok;
    }

    TlsIdentityCredentialStatus writeTlsIdentityCredentialSlot(
        uint8_t slot, const uint8_t *input, size_t length) override {
        if (slot > 1 || input == nullptr ||
            length != kTlsIdentityCredentialRecordBytes) {
            return TlsIdentityCredentialStatus::StorageFailure;
        }
        memcpy(credentials[slot], input, length);
        credential_lengths[slot] = length;
        return TlsIdentityCredentialStatus::Ok;
    }

    TlsIdentityCredentialStatus eraseTlsIdentityCredentialSlot(
        uint8_t slot) override {
        if (slot > 1) return TlsIdentityCredentialStatus::StorageFailure;
        if (credential_erases_until_failure != 0 &&
            --credential_erases_until_failure == 0) {
            return TlsIdentityCredentialStatus::StorageFailure;
        }
        CryptoProvider::secureZero(credentials[slot], sizeof(credentials[slot]));
        credential_lengths[slot] = 0;
        return TlsIdentityCredentialStatus::Ok;
    }
};

class ActiveStore final : public TlsIdentityActiveStateStore {
public:
    TlsIdentityDescriptor active = {};

    TlsIdentityActiveStateStatus loadActiveTlsIdentity(
        TlsIdentityDescriptor &output) override {
        output = active;
        return tlsIdentityDescriptorValid(output)
            ? TlsIdentityActiveStateStatus::Ok
            : TlsIdentityActiveStateStatus::InvalidState;
    }

    TlsIdentityActiveStateStatus commitActiveTlsIdentity(
        const TlsIdentityDescriptor &expected,
        const TlsIdentityCredential &candidate) override {
        if (memcmp(&active, &expected, sizeof(active)) != 0 ||
            !tlsIdentityCredentialValid(candidate)) {
            return TlsIdentityActiveStateStatus::InvalidState;
        }
        active = candidate.descriptor;
        return TlsIdentityActiveStateStatus::Ok;
    }
};

class MaterialVerifier final : public TlsIdentityMaterialVerifier {
public:
    bool verifyTlsIdentityMaterial(
        const TlsIdentityCredential &credential) override {
        return tlsIdentityCredentialValid(credential);
    }
};

bool hashBytes(const uint8_t *value, size_t length, uint8_t output[32]) {
    const ByteSpan span = {value, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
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
    value.certificate_length = 480;
    value.private_key_length = 121;
    for (size_t index = 0; index < value.certificate_length; ++index) {
        value.certificate_der[index] = static_cast<uint8_t>(seed + index);
    }
    for (size_t index = 0; index < value.private_key_length; ++index) {
        value.private_key_der[index] = static_cast<uint8_t>(seed ^ index);
    }
    memset(value.descriptor.spki_sha256, seed, 32);
    return hashBytes(value.certificate_der, value.certificate_length,
                     value.descriptor.certificate_sha256) &&
        hashBytes(value.private_key_der, value.private_key_length,
                  value.descriptor.private_key_sha256);
}

} // namespace

bool testTlsIdentityRuntimePowerCutRecovery() {
    RuntimeStore store;
    ActiveStore active_store;
    MaterialVerifier verifier;
    TlsIdentityCredential old_credential = {};
    TlsIdentityCredential candidate_credential = {};
    RL_CHECK(makeCredential(1, 0x21, old_credential));
    RL_CHECK(makeCredential(2, 0x63, candidate_credential));
    active_store.active = old_credential.descriptor;

    alignas(TlsIdentityRotationRecord)
        uint8_t rotation_workspace[kTlsIdentityRuntimeWorkspaceBytes] = {};
    alignas(TlsIdentityCredential)
        uint8_t credential_workspace[kTlsIdentityCredentialRecordBytes * 2] = {};
    TlsIdentityRotationRecord record = {};
    uint8_t board_id[16] = {};
    for (size_t index = 0; index < sizeof(board_id); ++index) {
        board_id[index] = static_cast<uint8_t>(0x10U + index);
    }
    RL_CHECK(initializeTlsIdentityRotation(
        board_id, old_credential.descriptor, record) ==
        TlsIdentityRotationStatus::Advanced);
    RL_CHECK(initializeTlsIdentityRotationMirrors(
        store, record, rotation_workspace, sizeof(rotation_workspace)) ==
        TlsIdentityRotationRecoveryStatus::Verified);
    RL_CHECK(writeTlsIdentityCredentialWithReadback(
        store, 1, old_credential, credential_workspace,
        sizeof(credential_workspace)) == TlsIdentityCredentialStatus::Ok);

    uint8_t board_private[32] = {};
    uint8_t board_public[65] = {};
    uint8_t sender_private[32] = {};
    uint8_t sender_public[65] = {};
    uint8_t vendor_private[32] = {};
    uint8_t vendor_public[65] = {};
    RL_CHECK(CryptoProvider::generateP256KeyPair(
        board_private, board_public) == CryptoStatus::Ok);
    RL_CHECK(CryptoProvider::generateP256KeyPair(
        sender_private, sender_public) == CryptoStatus::Ok);
    RL_CHECK(CryptoProvider::generateP256KeyPair(
        vendor_private, vendor_public) == CryptoStatus::Ok);

    TlsIdentityWrappedCredential wrapped = {};
    memcpy(wrapped.manifest.board_id, board_id, sizeof(board_id));
    for (size_t index = 0; index < 16; ++index) {
        wrapped.manifest.rotation_id[index] = static_cast<uint8_t>(0x70U + index);
    }
    wrapped.manifest.from_generation = 1;
    wrapped.manifest.candidate = candidate_credential.descriptor;
    wrapped.manifest.activation_not_before_epoch_ms = 1704067200000ULL;
    wrapped.manifest.activation_not_after_epoch_ms = 1790000000000ULL;
    RL_CHECK(computeTlsIdentityRotationManifestHash(
        wrapped.manifest, wrapped.manifest.rotation_hash) ==
        TlsIdentityRotationStatus::Advanced);
    const ByteSpan manifest_hash = {
        wrapped.manifest.rotation_hash,
        sizeof(wrapped.manifest.rotation_hash)};
    RL_CHECK(CryptoProvider::p256SignRawLowS(
        vendor_private, &manifest_hash, 1,
        wrapped.manifest.vendor_signature) == CryptoStatus::Ok);
    wrapped.certificate_length = candidate_credential.certificate_length;
    wrapped.encrypted_private_key_length =
        candidate_credential.private_key_length;
    memcpy(wrapped.certificate_der, candidate_credential.certificate_der,
           candidate_credential.certificate_length);
    memcpy(wrapped.sender_ephemeral_public_key, sender_public,
           sizeof(sender_public));
    for (size_t index = 0; index < sizeof(wrapped.nonce); ++index) {
        wrapped.nonce[index] = static_cast<uint8_t>(index + 1U);
    }
    uint8_t wrap_key[32] = {};
    RL_CHECK(deriveTlsIdentityPackageKey(
        sender_private, board_public, board_id,
        wrapped.manifest.rotation_id, 2,
        wrapped.manifest.rotation_hash, wrap_key) ==
        TlsIdentityPackageStatus::Ok);
    RL_CHECK(CryptoProvider::aes256GcmEncrypt(
        wrap_key, wrapped.nonce, wrapped.manifest.rotation_hash, 32,
        candidate_credential.private_key_der,
        candidate_credential.private_key_length,
        wrapped.encrypted_private_key, wrapped.authentication_tag) ==
        CryptoStatus::Ok);
    CryptoProvider::secureZero(wrap_key, sizeof(wrap_key));

    TlsIdentityCredential credential_work = {};
    RL_CHECK(stageTlsIdentityRuntime(
        store, store, verifier, record, wrapped, board_private, vendor_public,
        rotation_workspace, sizeof(rotation_workspace), credential_work,
        credential_workspace, sizeof(credential_workspace)) ==
        TlsIdentityRuntimeStatus::Advanced);
    RL_CHECK(record.phase == TlsIdentityRotationPhase::StagedNew);
    const uint64_t now = 1704067300000ULL;
    RL_CHECK(beginTlsIdentityRuntimeProbe(
        store, record, now, now + 300000U,
        rotation_workspace, sizeof(rotation_workspace)) ==
        TlsIdentityRuntimeStatus::Advanced);
    RL_CHECK(authenticateTlsIdentityRuntimeProbe(
        store, record, candidate_credential.descriptor.certificate_sha256,
        rotation_workspace, sizeof(rotation_workspace)) ==
        TlsIdentityRuntimeStatus::Advanced);

    // The v4 active root commits, then the journal write is torn. Boot must
    // observe the prepared grace deadline and candidate descriptor and finish
    // the one-way journal promotion without reviving the old authority.
    store.rotation_writes_until_failure = 3;
    const uint64_t grace_deadline = now + 604800000U;
    RL_CHECK(activateTlsIdentityRuntime(
        store, store, active_store, record, now, grace_deadline,
        rotation_workspace, sizeof(rotation_workspace), credential_work,
        credential_workspace, sizeof(credential_workspace)) ==
        TlsIdentityRuntimeStatus::StorageFailure);
    RL_CHECK(active_store.active.generation == 2);

    TlsIdentityRuntimeResult recovered = reconcileTlsIdentityRuntime(
        store, store, active_store,
        rotation_workspace, sizeof(rotation_workspace), credential_work,
        credential_workspace, sizeof(credential_workspace));
    RL_CHECK(recovered.status == TlsIdentityRuntimeStatus::Ready);
    RL_CHECK(recovered.record.phase == TlsIdentityRotationPhase::GraceOld);
    record = recovered.record;
    // Journal finalization is durable before credential deletion. A torn
    // cleanup must not be acknowledged, and boot must infer the inactive slot
    // from active-generation parity after `retiring` has been scrubbed.
    store.credential_erases_until_failure = 1;
    RL_CHECK(finalizeTlsIdentityRuntime(
        store, store, record, grace_deadline,
        rotation_workspace, sizeof(rotation_workspace)) ==
        TlsIdentityRuntimeStatus::CleanupPending);
    RL_CHECK(record.phase == TlsIdentityRotationPhase::Finalized);
    size_t retained_length = 0;
    RL_CHECK(store.readTlsIdentityCredentialSlot(
        1, credential_workspace, sizeof(credential_workspace),
        retained_length) == TlsIdentityCredentialStatus::Ok);
    RL_CHECK(retained_length == kTlsIdentityCredentialRecordBytes);
    recovered = reconcileTlsIdentityRuntime(
        store, store, active_store,
        rotation_workspace, sizeof(rotation_workspace), credential_work,
        credential_workspace, sizeof(credential_workspace));
    RL_CHECK(recovered.status == TlsIdentityRuntimeStatus::Ready);
    RL_CHECK(recovered.record.phase == TlsIdentityRotationPhase::Finalized);
    record = recovered.record;
    size_t retired_length = 99;
    RL_CHECK(store.readTlsIdentityCredentialSlot(
        1, credential_workspace, sizeof(credential_workspace),
        retired_length) == TlsIdentityCredentialStatus::Empty);
    RL_CHECK(retired_length == 0);

    CryptoProvider::secureZero(&wrapped, sizeof(wrapped));
    CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
    CryptoProvider::secureZero(&old_credential, sizeof(old_credential));
    CryptoProvider::secureZero(&candidate_credential, sizeof(candidate_credential));
    CryptoProvider::secureZero(board_private, sizeof(board_private));
    CryptoProvider::secureZero(sender_private, sizeof(sender_private));
    CryptoProvider::secureZero(vendor_private, sizeof(vendor_private));
    return true;
}

bool testTlsIdentityRuntimePreparedActivationBootResume() {
    RuntimeStore store;
    ActiveStore active_store;
    TlsIdentityCredential old_credential = {};
    TlsIdentityCredential candidate_credential = {};
    RL_CHECK(makeCredential(1, 0x31, old_credential));
    RL_CHECK(makeCredential(2, 0x72, candidate_credential));
    active_store.active = old_credential.descriptor;

    alignas(TlsIdentityRotationRecord)
        uint8_t rotation_workspace[kTlsIdentityRuntimeWorkspaceBytes] = {};
    alignas(TlsIdentityCredential)
        uint8_t credential_workspace[kTlsIdentityCredentialRecordBytes * 2] = {};
    TlsIdentityRotationRecord record = {};
    uint8_t board_id[16] = {};
    for (size_t index = 0; index < sizeof(board_id); ++index) {
        board_id[index] = static_cast<uint8_t>(0x20U + index);
    }
    RL_CHECK(initializeTlsIdentityRotation(
        board_id, old_credential.descriptor, record) ==
        TlsIdentityRotationStatus::Advanced);
    RL_CHECK(initializeTlsIdentityRotationMirrors(
        store, record, rotation_workspace, sizeof(rotation_workspace)) ==
        TlsIdentityRotationRecoveryStatus::Verified);
    TlsIdentityRotationRecord staged = record;
    staged.record_generation = record.record_generation + 1U;
    staged.phase = TlsIdentityRotationPhase::StagedNew;
    staged.prepared = candidate_credential.descriptor;
    for (size_t index = 0; index < sizeof(staged.rotation_id); ++index) {
        staged.rotation_id[index] = static_cast<uint8_t>(0x50U + index);
    }
    memset(staged.rotation_hash, 0xA5, sizeof(staged.rotation_hash));
    RL_CHECK(tlsIdentityRotationRecordValid(staged));
    RL_CHECK(commitTlsIdentityRotationSuccessor(
        store, record, staged, rotation_workspace,
        sizeof(rotation_workspace)) ==
        TlsIdentityRotationRecoveryStatus::Verified);
    record = staged;
    const uint64_t now = 1704067200000ULL;
    TlsIdentityRotationRecord probe = {};
    RL_CHECK(beginTlsIdentityProbe(
        record, now, now + 300000U, probe) ==
        TlsIdentityRotationStatus::Advanced);
    RL_CHECK(commitTlsIdentityRotationSuccessor(
        store, record, probe, rotation_workspace,
        sizeof(rotation_workspace)) ==
        TlsIdentityRotationRecoveryStatus::Verified);
    record = probe;
    TlsIdentityRotationRecord authenticated = {};
    RL_CHECK(markTlsIdentityAuthenticated(
        record, candidate_credential.descriptor.certificate_sha256,
        authenticated) == TlsIdentityRotationStatus::Advanced);
    RL_CHECK(commitTlsIdentityRotationSuccessor(
        store, record, authenticated, rotation_workspace,
        sizeof(rotation_workspace)) ==
        TlsIdentityRotationRecoveryStatus::Verified);
    record = authenticated;
    TlsIdentityRotationRecord prepared = {};
    RL_CHECK(prepareTlsIdentityGrace(
        record, now, now + 604800000U, prepared) ==
        TlsIdentityRotationStatus::Advanced);
    RL_CHECK(tlsIdentityRotationRecordValid(prepared));
    RL_CHECK(commitTlsIdentityRotationSuccessor(
        store, record, prepared, rotation_workspace,
        sizeof(rotation_workspace)) ==
        TlsIdentityRotationRecoveryStatus::Verified);
    RL_CHECK(writeTlsIdentityCredentialWithReadback(
        store, 1, old_credential, credential_workspace,
        sizeof(credential_workspace)) == TlsIdentityCredentialStatus::Ok);
    RL_CHECK(writeTlsIdentityCredentialWithReadback(
        store, 0, candidate_credential, credential_workspace,
        sizeof(credential_workspace)) == TlsIdentityCredentialStatus::Ok);

    TlsIdentityCredential credential_work = {};
    const TlsIdentityRuntimeResult recovered = reconcileTlsIdentityRuntime(
        store, store, active_store,
        rotation_workspace, sizeof(rotation_workspace), credential_work,
        credential_workspace, sizeof(credential_workspace));
    RL_CHECK(recovered.status == TlsIdentityRuntimeStatus::Ready);
    RL_CHECK(recovered.record.phase == TlsIdentityRotationPhase::GraceOld);
    RL_CHECK(active_store.active.generation == 2);
    RL_CHECK(memcmp(active_store.active.certificate_sha256,
                    candidate_credential.descriptor.certificate_sha256,
                    sizeof(active_store.active.certificate_sha256)) == 0);

    CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
    CryptoProvider::secureZero(&old_credential, sizeof(old_credential));
    CryptoProvider::secureZero(&candidate_credential,
                               sizeof(candidate_credential));
    return true;
}
