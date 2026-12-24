#include "test_support.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/tls_identity_rotation.h"

using namespace rangelink;
using namespace rangelink::production;

namespace {

void fillTls(uint8_t *value, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        value[index] = static_cast<uint8_t>(seed + index * 3U);
    }
}

TlsIdentityDescriptor descriptor(uint64_t generation, uint8_t seed) {
    TlsIdentityDescriptor value = {};
    value.generation = generation;
    fillTls(value.certificate_sha256, 32, seed);
    fillTls(value.spki_sha256, 32, static_cast<uint8_t>(seed + 1U));
    fillTls(value.private_key_sha256, 32, static_cast<uint8_t>(seed + 2U));
    value.not_before_epoch_ms = 1000;
    value.not_after_epoch_ms = 100000;
    return value;
}

class MemoryTlsRotationStore final : public TlsIdentityRotationBlobStore {
public:
    uint8_t images[2][kTlsIdentityRotationRecordBytes] = {};
    size_t lengths[2] = {};
    bool drop_next_write = false;

    TlsIdentityRotationStorageStatus readTlsIdentityRotationSlot(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length
    ) override {
        length = 0;
        if (slot > 1 || output == nullptr) {
            return TlsIdentityRotationStorageStatus::IoFailure;
        }
        if (lengths[slot] == 0) return TlsIdentityRotationStorageStatus::Empty;
        if (capacity < lengths[slot]) {
            return TlsIdentityRotationStorageStatus::IoFailure;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return TlsIdentityRotationStorageStatus::Ok;
    }

    TlsIdentityRotationStorageStatus writeTlsIdentityRotationSlot(
        uint8_t slot, const uint8_t *input, size_t length
    ) override {
        if (slot > 1 || input == nullptr ||
            length != kTlsIdentityRotationRecordBytes) {
            return TlsIdentityRotationStorageStatus::IoFailure;
        }
        if (drop_next_write) {
            drop_next_write = false;
            return TlsIdentityRotationStorageStatus::Ok;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return TlsIdentityRotationStorageStatus::Ok;
    }
};

bool repairTls(
    MemoryTlsRotationStore &store,
    uint8_t *workspace,
    size_t capacity
) {
    TlsIdentityRotationRecovery recovery = recoverTlsIdentityRotation(
        store, workspace, capacity);
    return recovery.status ==
            TlsIdentityRotationRecoveryStatus::RepairRequired &&
        repairTlsIdentityRotationMirror(
            store, recovery, workspace, capacity) ==
            TlsIdentityRotationRecoveryStatus::Verified;
}

} // namespace

bool testTlsIdentityRotationLifecycleAndPowerCuts() {
    uint8_t board_id[16] = {};
    fillTls(board_id, sizeof(board_id), 0x11);
    TlsIdentityRotationRecord initial = {};
    RL_CHECK_EQ(
        initializeTlsIdentityRotation(
            board_id, descriptor(1, 0x21), initial),
        TlsIdentityRotationStatus::Advanced);

    uint8_t vendor_private[32] = {};
    uint8_t vendor_public[65] = {};
    RL_CHECK_EQ(CryptoProvider::generateP256KeyPair(
                    vendor_private, vendor_public), CryptoStatus::Ok);
    TlsIdentityRotationManifest manifest = {};
    memcpy(manifest.board_id, board_id, sizeof(board_id));
    fillTls(manifest.rotation_id, sizeof(manifest.rotation_id), 0x31);
    manifest.from_generation = 1;
    manifest.candidate = descriptor(2, 0x41);
    manifest.activation_not_before_epoch_ms = 2000;
    manifest.activation_not_after_epoch_ms = 90000;
    RL_CHECK_EQ(computeTlsIdentityRotationManifestHash(
                    manifest, manifest.rotation_hash),
                TlsIdentityRotationStatus::Advanced);
    const ByteSpan signed_hash[] = {
        {manifest.rotation_hash, sizeof(manifest.rotation_hash)},
    };
    RL_CHECK_EQ(CryptoProvider::p256SignRawLowS(
                    vendor_private, signed_hash, 1,
                    manifest.vendor_signature), CryptoStatus::Ok);

    TlsIdentityRotationRecord staged = {};
    RL_CHECK_EQ(stageTlsIdentityRotation(
                    initial, manifest, vendor_public, false, staged),
                TlsIdentityRotationStatus::CertificateRejected);
    RL_CHECK_EQ(stageTlsIdentityRotation(
                    initial, manifest, vendor_public, true, staged),
                TlsIdentityRotationStatus::Advanced);
    TlsIdentityRotationRecord probe = {};
    RL_CHECK_EQ(beginTlsIdentityProbe(staged, 5000, 10000, probe),
                TlsIdentityRotationStatus::Advanced);
    TlsIdentityRotationRecord authenticated = {};
    RL_CHECK_EQ(markTlsIdentityAuthenticated(
                    probe, manifest.candidate.certificate_sha256,
                    authenticated),
                TlsIdentityRotationStatus::Advanced);
    TlsIdentityRotationRecord activation_prepared = {};
    RL_CHECK_EQ(prepareTlsIdentityGrace(
                    authenticated, 6000, 12000, activation_prepared),
                TlsIdentityRotationStatus::Advanced);
    RL_CHECK_EQ(activation_prepared.phase,
                TlsIdentityRotationPhase::NewAuthenticated);
    TlsIdentityRotationRecord grace = {};
    RL_CHECK_EQ(activateTlsIdentityGrace(
                    activation_prepared, 6000, 12000, grace),
                TlsIdentityRotationStatus::Advanced);
    RL_CHECK_EQ(grace.active.generation, 2U);
    RL_CHECK_EQ(grace.retiring.generation, 1U);
    TlsIdentityRotationRecord finalized = {};
    RL_CHECK_EQ(finalizeTlsIdentityRotation(grace, 11999, finalized),
                TlsIdentityRotationStatus::InvalidState);
    RL_CHECK_EQ(finalizeTlsIdentityRotation(grace, 12000, finalized),
                TlsIdentityRotationStatus::Advanced);
    RL_CHECK_EQ(finalized.phase, TlsIdentityRotationPhase::Finalized);
    RL_CHECK_EQ(finalized.active.generation, 2U);

    TlsIdentityRotationRecord aborted = {};
    RL_CHECK_EQ(abortUnprovenTlsIdentityRotation(probe, aborted),
                TlsIdentityRotationStatus::Advanced);
    RL_CHECK_EQ(aborted.phase, TlsIdentityRotationPhase::ActiveOld);
    RL_CHECK_EQ(aborted.active.generation, 1U);

    MemoryTlsRotationStore store;
    alignas(TlsIdentityRotationRecord)
        uint8_t workspace[kTlsIdentityRotationWorkspaceBytes] = {};
    RL_CHECK_EQ(initializeTlsIdentityRotationMirrors(
                    store, initial, workspace, sizeof(workspace)),
                TlsIdentityRotationRecoveryStatus::Verified);
    store.drop_next_write = true;
    RL_CHECK_EQ(commitTlsIdentityRotationSuccessor(
                    store, initial, staged, workspace, sizeof(workspace)),
                TlsIdentityRotationRecoveryStatus::ReadbackFailure);
    TlsIdentityRotationRecovery recovered = recoverTlsIdentityRotation(
        store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status,
                TlsIdentityRotationRecoveryStatus::Verified);
    RL_CHECK(tlsIdentityRotationRecordsEqual(recovered.record, initial));

    const TlsIdentityRotationRecord *chain[] = {
        &staged, &probe, &authenticated, &activation_prepared, &grace,
        &finalized,
    };
    const TlsIdentityRotationRecord *previous = &initial;
    for (const TlsIdentityRotationRecord *next : chain) {
        RL_CHECK_EQ(commitTlsIdentityRotationSuccessor(
                        store, *previous, *next,
                        workspace, sizeof(workspace)),
                    TlsIdentityRotationRecoveryStatus::Verified);
        RL_CHECK(repairTls(store, workspace, sizeof(workspace)));
        previous = next;
    }
    recovered = recoverTlsIdentityRotation(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status,
                TlsIdentityRotationRecoveryStatus::Verified);
    RL_CHECK(tlsIdentityRotationRecordsEqual(recovered.record, finalized));

    TlsIdentityRotationRecord divergent = finalized;
    divergent.active.certificate_sha256[0] ^= 1U;
    RL_CHECK_EQ(encodeTlsIdentityRotationRecord(
                    divergent, store.images[1], sizeof(store.images[1])),
                TlsIdentityRotationRecoveryStatus::Verified);
    store.lengths[1] = kTlsIdentityRotationRecordBytes;
    recovered = recoverTlsIdentityRotation(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status,
                TlsIdentityRotationRecoveryStatus::Divergent);

    CryptoProvider::secureZero(vendor_private, sizeof(vendor_private));
    CryptoProvider::secureZero(workspace, sizeof(workspace));
    return true;
}
