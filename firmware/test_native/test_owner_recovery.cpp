#include "test_support.h"

#include <string.h>

#include "rangelink_production/owner_recovery.h"

using namespace rangelink;
using namespace rangelink::core;
using namespace rangelink::production;

namespace {

class MemoryOwnerRecoveryStore final : public OwnerRecoveryBlobStore {
public:
    uint8_t images[2][kOwnerRecoveryRecordBytes] = {};
    size_t lengths[2] = {};
    bool read_fail[2] = {};
    bool drop_next_write = false;
    bool corrupt_next_write = false;

    OwnerRecoveryStorageStatus readOwnerRecoverySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || read_fail[slot]) {
            return OwnerRecoveryStorageStatus::IoFailure;
        }
        if (lengths[slot] == 0) return OwnerRecoveryStorageStatus::Empty;
        if (output == nullptr || capacity < lengths[slot]) {
            return OwnerRecoveryStorageStatus::IoFailure;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return OwnerRecoveryStorageStatus::Ok;
    }

    OwnerRecoveryStorageStatus writeOwnerRecoverySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1 || input == nullptr ||
            length != kOwnerRecoveryRecordBytes) {
            return OwnerRecoveryStorageStatus::IoFailure;
        }
        if (drop_next_write) {
            drop_next_write = false;
            return OwnerRecoveryStorageStatus::Ok;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        if (corrupt_next_write) {
            corrupt_next_write = false;
            images[slot][100] ^= 1U;
        }
        return OwnerRecoveryStorageStatus::Ok;
    }
};

class MemoryOwnerControllerStore final : public ControllerRotationBlobStore {
public:
    uint8_t images[2][kControllerRotationRecordBytes] = {};
    size_t lengths[2] = {};

    ControllerRotationStorageStatus readControllerRotationSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || output == nullptr) {
            return ControllerRotationStorageStatus::IoFailure;
        }
        if (lengths[slot] == 0) {
            return ControllerRotationStorageStatus::Empty;
        }
        if (capacity < lengths[slot]) {
            return ControllerRotationStorageStatus::IoFailure;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return ControllerRotationStorageStatus::Ok;
    }

    ControllerRotationStorageStatus writeControllerRotationSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1 || input == nullptr ||
            length != kControllerRotationRecordBytes) {
            return ControllerRotationStorageStatus::IoFailure;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return ControllerRotationStorageStatus::Ok;
    }
};

class MemoryOwnerStateStore final : public StateBlobStore {
public:
    uint8_t images[2][kPersistentImageMaximumBytes] = {};
    size_t lengths[2] = {};
    bool fail_next_write = false;

    bool readSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1 || input == nullptr ||
            length > kPersistentImageMaximumBytes) {
            return false;
        }
        if (fail_next_write) {
            fail_next_write = false;
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }
};

bool repairOwnerJournal(
    MemoryOwnerRecoveryStore &store,
    uint8_t *workspace,
    size_t capacity
) {
    OwnerRecoveryJournalResult recovered = recoverOwnerRecoveryJournal(
        store, workspace, capacity);
    return recovered.status == OwnerRecoveryJournalStatus::RepairRequired &&
        repairOwnerRecoveryMirror(
            store, recovered, workspace, capacity) ==
            OwnerRecoveryJournalStatus::Verified;
}

constexpr uint8_t kP256SpkiPrefix[] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00,
};

void fill(uint8_t *value, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        value[index] = static_cast<uint8_t>(seed + index * 7U);
    }
}

ControllerCredentialAuthority candidateAuthority() {
    ControllerCredentialAuthority value = {};
    fill(value.credential_id, sizeof(value.credential_id), 0x71);
    value.key_id = 23;
    value.generation = 12;
    fill(value.proof_key, sizeof(value.proof_key), 0x81);
    return value;
}

bool recoverySpkiDigest(const uint8_t public_key[65], uint8_t output[32]) {
    const ByteSpan spans[] = {
        {kP256SpkiPrefix, sizeof(kP256SpkiPrefix)},
        {public_key, 65},
    };
    return CryptoProvider::sha256(spans, 2, output) == CryptoStatus::Ok;
}

OwnerRecoveryRequest recoveryRequest(
    const OwnerRecoveryRecord &window,
    const uint8_t public_key[65]
) {
    OwnerRecoveryRequest request = {};
    fill(request.request_id, sizeof(request.request_id), 0x31);
    request.window_generation = window.window_generation;
    memcpy(request.challenge_nonce, window.challenge_nonce,
           sizeof(request.challenge_nonce));
    request.prior_board_epoch = window.prior_board_epoch;
    request.next_board_epoch = window.prior_board_epoch + 1U;
    request.prior_controller_epoch = window.prior_controller_epoch;
    request.next_controller_epoch = window.prior_controller_epoch + 1U;
    request.candidate = candidateAuthority();
    memcpy(request.recovery_public_key, public_key,
           sizeof(request.recovery_public_key));
    return request;
}

bool signRequest(
    const uint8_t private_key[32],
    const uint8_t board_id[16],
    OwnerRecoveryRequest &request
) {
    uint8_t digest[32] = {};
    if (computeOwnerRecoveryRequestDigest(board_id, request, digest) !=
            OwnerRecoveryStatus::Advanced) {
        return false;
    }
    const ByteSpan span[] = {{digest, sizeof(digest)}};
    const bool signed_ok = CryptoProvider::p256SignRawLowS(
        private_key, span, 1, request.signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(digest, sizeof(digest));
    return signed_ok;
}

void fillPairedState(PersistentState &state, const uint8_t board_id[16]) {
    initializeEmptyState(state, 90);
    state.board_revision = 5;
    memcpy(state.provisioning.board_id.bytes, board_id,
           sizeof(state.provisioning.board_id.bytes));
    state.pairing.claim_code_provisioned = true;
    state.pairing.claim_consumed = true;
    state.pairing.pairing_provisioned = true;
    state.pairing.claim_generation = 2;
    fill(state.pairing.claim_credential_id.bytes,
         sizeof(state.pairing.claim_credential_id.bytes), 0x21);
    fill(state.pairing.credential_id.bytes,
         sizeof(state.pairing.credential_id.bytes), 0x22);
    fill(state.pairing.token_verifier,
         sizeof(state.pairing.token_verifier), 0x23);
    state.pairing.key_id = 7;
    state.pairing.epoch = 70;
    state.pairing.credential_generation = 11;
    state.pairing.next_receive_sequence = 42;
    state.pairing.next_transmit_sequence = 51;
    state.request_results[0].occupied = true;
    fill(state.request_results[0].request_id.bytes,
         sizeof(state.request_results[0].request_id.bytes), 0x24);
    fill(state.request_results[0].body_hash,
         sizeof(state.request_results[0].body_hash), 0x25);
    state.request_results[0].result_code = 1;
    state.request_results[0].result_generation = 1;
    state.request_results[0].record_index = 0;
    fill(state.request_results[0].device_id.bytes,
         sizeof(state.request_results[0].device_id.bytes), 0x26);
    fill(state.request_results[0].registration_id.bytes,
         sizeof(state.request_results[0].registration_id.bytes), 0x27);
    state.request_results[0].state = PersistentRegistrationState::Approved;
    state.request_results[0].status_generation = 2;
    state.request_results[0].credential_generation = 4;
    state.request_results[0].updated_at_ms = 10;
    state.request_results[0].expires_at_ms = 20;

    PersistentRegistration &record = state.registrations[0];
    record.occupied = true;
    record.state = PersistentRegistrationState::Approved;
    fill(record.device_id.bytes, sizeof(record.device_id.bytes), 0x41);
    fill(record.active_request_id.bytes,
         sizeof(record.active_request_id.bytes), 0x42);
    fill(record.registration_id.bytes,
         sizeof(record.registration_id.bytes), 0x43);
    fill(record.identity_fingerprint.bytes,
         sizeof(record.identity_fingerprint.bytes), 0x44);
    record.identity_public_key[0] = 0x04;
    fill(record.identity_public_key + 1,
         sizeof(record.identity_public_key) - 1U, 0x45);
    const uint8_t alias[] = {'P', 'r', 'i', 'v', 'a', 't', 'e'};
    memcpy(record.alias.bytes, alias, sizeof(alias));
    record.alias.byte_length = sizeof(alias);
    record.alias.scalar_count = sizeof(alias);
    record.alias.nfc_asserted = true;
    record.status_generation = 3;
    record.credential_generation = 4;
    record.policy_revision = 2;
    record.threshold_mm = 1500;
    fill(record.capability_digest, sizeof(record.capability_digest), 0x46);
    record.updated_at_ms = 100;
    record.last_seen_ms = 99;
}

} // namespace

bool testOwnerRecoveryProofLockAndStateRevocation() {
    uint8_t board_id[16] = {};
    fill(board_id, sizeof(board_id), 0x11);
    uint8_t recovery_private[32] = {};
    uint8_t recovery_public[65] = {};
    RL_CHECK_EQ(
        CryptoProvider::generateP256KeyPair(
            recovery_private, recovery_public),
        CryptoStatus::Ok);
    uint8_t recovery_spki_sha256[32] = {};
    RL_CHECK(recoverySpkiDigest(recovery_public, recovery_spki_sha256));

    OwnerRecoveryRecord base = {};
    RL_CHECK_EQ(
        initializeOwnerRecovery(board_id, recovery_spki_sha256, base),
        OwnerRecoveryStatus::Advanced);
    uint8_t challenge[16] = {};
    fill(challenge, sizeof(challenge), 0x51);
    OwnerRecoveryRecord window = {};
    RL_CHECK_EQ(
        openOwnerRecoveryWindow(base, challenge, 90, 70, window),
        OwnerRecoveryStatus::Advanced);

    OwnerRecoveryRequest wrong = recoveryRequest(window, recovery_public);
    fill(wrong.signature, sizeof(wrong.signature), 0x91);
    OwnerRecoveryRecord failed = {};
    for (uint8_t attempt = 1; attempt <= kOwnerRecoveryMaximumFailures;
         ++attempt) {
        RL_CHECK_EQ(
            authorizeOwnerRecovery(window, wrong, failed),
            OwnerRecoveryStatus::AuthenticationFailureRecorded);
        RL_CHECK_EQ(failed.failed_attempts, attempt);
        window = failed;
    }
    RL_CHECK_EQ(window.phase, OwnerRecoveryPhase::Locked);
    OwnerRecoveryRecord blocked = {};
    RL_CHECK_EQ(
        openOwnerRecoveryWindow(window, challenge, 90, 70, blocked),
        OwnerRecoveryStatus::Locked);
    RL_CHECK_EQ(
        closeInterruptedOwnerRecoveryWindow(window, blocked),
        OwnerRecoveryStatus::Idempotent);
    RL_CHECK_EQ(blocked.phase, OwnerRecoveryPhase::Locked);

    OwnerRecoveryRecord fresh = {};
    RL_CHECK_EQ(
        initializeOwnerRecovery(board_id, recovery_spki_sha256, fresh),
        OwnerRecoveryStatus::Advanced);
    RL_CHECK_EQ(
        openOwnerRecoveryWindow(fresh, challenge, 90, 70, window),
        OwnerRecoveryStatus::Advanced);
    OwnerRecoveryRequest request = recoveryRequest(window, recovery_public);
    RL_CHECK(signRequest(recovery_private, board_id, request));
    OwnerRecoveryRecord authorized = {};
    RL_CHECK_EQ(
        authorizeOwnerRecovery(window, request, authorized),
        OwnerRecoveryStatus::Advanced);
    RL_CHECK_EQ(authorized.phase, OwnerRecoveryPhase::Authorized);

    ControllerCredentialAuthority old_controller = {};
    fill(old_controller.credential_id, sizeof(old_controller.credential_id),
         0x22);
    old_controller.key_id = 7;
    old_controller.generation = 11;
    fill(old_controller.proof_key, sizeof(old_controller.proof_key), 0x23);
    ControllerRotationRecord old_rotation = {};
    RL_CHECK_EQ(
        initializeControllerRotation(
            board_id, 70, old_controller, old_rotation),
        ControllerRotationStatus::Advanced);
    MemoryOwnerControllerStore controller_store;
    alignas(ControllerRotationRecord)
        uint8_t controller_workspace[kControllerRotationWorkspaceBytes] = {};
    RL_CHECK_EQ(
        initializeControllerRotationMirrors(
            controller_store, old_rotation, controller_workspace,
            sizeof(controller_workspace)),
        ControllerRotationRecoveryStatus::Verified);
    ControllerRotationRecord recovered_controller = {};
    RL_CHECK_EQ(
        applyOwnerRecoveryToControllerRotation(
            controller_store, authorized, controller_workspace,
            sizeof(controller_workspace), recovered_controller),
        OwnerRecoveryJournalStatus::Verified);
    RL_CHECK_EQ(recovered_controller.phase,
                ControllerRotationPhase::Finalized);
    RL_CHECK_EQ(recovered_controller.controller_epoch, 71U);
    RL_CHECK_EQ(recovered_controller.active.key_id,
                authorized.candidate.key_id);
    RL_CHECK(!controllerCredentialMayAuthenticate(
        recovered_controller, old_controller));
    RL_CHECK(controllerCredentialMayAuthenticate(
        recovered_controller, authorized.candidate));

    PersistentState current = {};
    fillPairedState(current, board_id);
    const PersistentProvisioning immutable_provisioning = current.provisioning;
    PersistentState recovered = {};
    RL_CHECK_EQ(
        buildOwnerRecoveredPersistentState(current, authorized, recovered),
        OwnerRecoveryStatus::Advanced);
    RL_CHECK_EQ(recovered.board_epoch, 91U);
    RL_CHECK_EQ(recovered.pairing.epoch, 71U);
    RL_CHECK_EQ(recovered.pairing.key_id, request.candidate.key_id);
    RL_CHECK_EQ(recovered.pairing.credential_generation,
                request.candidate.generation);
    RL_CHECK(memcmp(recovered.pairing.token_verifier,
                    request.candidate.proof_key, 32) == 0);
    RL_CHECK_EQ(recovered.pairing.next_receive_sequence, 1U);
    RL_CHECK_EQ(recovered.pairing.next_transmit_sequence, 1U);
    RL_CHECK(!recovered.request_results[0].occupied);
    RL_CHECK_EQ(recovered.registrations[0].state,
                PersistentRegistrationState::Revoked);
    RL_CHECK(recovered.registrations[0].tombstone);
    RL_CHECK_EQ(recovered.registrations[0].alias.byte_length, 0U);
    RL_CHECK(core::fixedBytesAreZero(
        recovered.registrations[0].identity_fingerprint));
    RL_CHECK_EQ(recovered.registrations[0].last_seen_ms, 0U);
    RL_CHECK(memcmp(&recovered.provisioning, &immutable_provisioning,
                    sizeof(immutable_provisioning)) == 0);
    uint8_t encoded[kPersistentImageMaximumBytes] = {};
    size_t encoded_length = 0;
    RL_CHECK_EQ(
        encodePersistentState(recovered, encoded, sizeof(encoded),
                              encoded_length),
        StateCodecStatus::Ok);

    OwnerRecoveryRecord finalized = {};
    RL_CHECK_EQ(
        finalizeOwnerRecovery(authorized, finalized),
        OwnerRecoveryStatus::Advanced);
    RL_CHECK_EQ(finalized.phase, OwnerRecoveryPhase::Finalized);
    RL_CHECK(ownerRecoveryRecordValid(authorized));
    RL_CHECK(ownerRecoveryRecordValid(finalized));
    RL_CHECK(memcmp(finalized.request_digest, authorized.request_digest,
                    sizeof(finalized.request_digest)) == 0);
    uint8_t zero_proof[32] = {};
    RL_CHECK(memcmp(finalized.candidate.proof_key, zero_proof,
                    sizeof(finalized.candidate.proof_key)) == 0);

    CryptoProvider::secureZero(recovery_private, sizeof(recovery_private));
    CryptoProvider::secureZero(&current, sizeof(current));
    CryptoProvider::secureZero(&recovered, sizeof(recovered));
    CryptoProvider::secureZero(&authorized, sizeof(authorized));
    CryptoProvider::secureZero(&finalized, sizeof(finalized));
    CryptoProvider::secureZero(
        controller_workspace, sizeof(controller_workspace));
    CryptoProvider::secureZero(
        &recovered_controller, sizeof(recovered_controller));
    return true;
}

bool testOwnerRecoveryJournalPowerCutsAndDivergence() {
    uint8_t board_id[16] = {};
    uint8_t recovery_digest[32] = {};
    uint8_t challenge[16] = {};
    fill(board_id, sizeof(board_id), 0x14);
    fill(recovery_digest, sizeof(recovery_digest), 0x24);
    fill(challenge, sizeof(challenge), 0x34);
    OwnerRecoveryRecord initial = {};
    RL_CHECK_EQ(
        initializeOwnerRecovery(board_id, recovery_digest, initial),
        OwnerRecoveryStatus::Advanced);

    MemoryOwnerRecoveryStore store;
    alignas(OwnerRecoveryRecord)
        uint8_t workspace[kOwnerRecoveryWorkspaceBytes] = {};
    alignas(OwnerRecoveryRecord)
        uint8_t misaligned[kOwnerRecoveryWorkspaceBytes + 1] = {};
    RL_CHECK_EQ(
        recoverOwnerRecoveryJournal(
            store, misaligned + 1, kOwnerRecoveryWorkspaceBytes).status,
        OwnerRecoveryJournalStatus::InvalidArgument);
    RL_CHECK_EQ(
        initializeOwnerRecoveryMirrors(
            store, initial, workspace, sizeof(workspace)),
        OwnerRecoveryJournalStatus::Verified);

    OwnerRecoveryRecord window = {};
    RL_CHECK_EQ(
        openOwnerRecoveryWindow(initial, challenge, 91, 71, window),
        OwnerRecoveryStatus::Advanced);
    store.drop_next_write = true;
    RL_CHECK_EQ(
        commitOwnerRecoverySuccessor(
            store, initial, window, workspace, sizeof(workspace)),
        OwnerRecoveryJournalStatus::ReadbackFailure);
    OwnerRecoveryJournalResult recovered = recoverOwnerRecoveryJournal(
        store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, OwnerRecoveryJournalStatus::Verified);
    RL_CHECK(ownerRecoveryRecordsEqual(recovered.record, initial));

    RL_CHECK_EQ(
        commitOwnerRecoverySuccessor(
            store, initial, window, workspace, sizeof(workspace)),
        OwnerRecoveryJournalStatus::Verified);
    recovered = recoverOwnerRecoveryJournal(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, OwnerRecoveryJournalStatus::RepairRequired);
    RL_CHECK_EQ(
        repairOwnerRecoveryMirror(
            store, recovered, workspace, sizeof(workspace)),
        OwnerRecoveryJournalStatus::Verified);

    // Each failed proof is durable before another proof can be processed; the
    // fifth successor remains locked across reboot and mirror repair.
    OwnerRecoveryRequest wrong = {};
    fill(wrong.request_id, sizeof(wrong.request_id), 0x44);
    wrong.window_generation = window.window_generation;
    memcpy(wrong.challenge_nonce, window.challenge_nonce,
           sizeof(wrong.challenge_nonce));
    wrong.prior_board_epoch = window.prior_board_epoch;
    wrong.next_board_epoch = window.prior_board_epoch + 1U;
    wrong.prior_controller_epoch = window.prior_controller_epoch;
    wrong.next_controller_epoch = window.prior_controller_epoch + 1U;
    wrong.candidate = candidateAuthority();
    wrong.recovery_public_key[0] = 0x04;
    fill(wrong.recovery_public_key + 1,
         sizeof(wrong.recovery_public_key) - 1U, 0x54);
    fill(wrong.signature, sizeof(wrong.signature), 0x64);
    OwnerRecoveryRecord previous = window;
    for (uint8_t attempt = 1; attempt <= kOwnerRecoveryMaximumFailures;
         ++attempt) {
        OwnerRecoveryRecord failed = {};
        RL_CHECK_EQ(
            authorizeOwnerRecovery(previous, wrong, failed),
            OwnerRecoveryStatus::AuthenticationFailureRecorded);
        RL_CHECK_EQ(
            commitOwnerRecoverySuccessor(
                store, previous, failed, workspace, sizeof(workspace)),
            OwnerRecoveryJournalStatus::Verified);
        recovered = recoverOwnerRecoveryJournal(
            store, workspace, sizeof(workspace));
        RL_CHECK_EQ(
            recovered.status, OwnerRecoveryJournalStatus::RepairRequired);
        RL_CHECK_EQ(
            repairOwnerRecoveryMirror(
                store, recovered, workspace, sizeof(workspace)),
            OwnerRecoveryJournalStatus::Verified);
        previous = failed;
    }
    RL_CHECK_EQ(previous.phase, OwnerRecoveryPhase::Locked);
    recovered = recoverOwnerRecoveryJournal(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, OwnerRecoveryJournalStatus::Verified);
    RL_CHECK_EQ(recovered.record.phase, OwnerRecoveryPhase::Locked);

    OwnerRecoveryRecord divergent = recovered.record;
    divergent.recovery_spki_sha256[0] ^= 1U;
    RL_CHECK_EQ(
        encodeOwnerRecoveryRecord(
            divergent, store.images[1], sizeof(store.images[1])),
        OwnerRecoveryStatus::Advanced);
    store.lengths[1] = kOwnerRecoveryRecordBytes;
    recovered = recoverOwnerRecoveryJournal(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, OwnerRecoveryJournalStatus::Divergent);

    memcpy(store.images[1], store.images[0], kOwnerRecoveryRecordBytes);
    store.images[1][4] = 0;
    store.images[1][5] = 2;
    recovered = recoverOwnerRecoveryJournal(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, OwnerRecoveryJournalStatus::FutureSchema);
    CryptoProvider::secureZero(workspace, sizeof(workspace));
    return true;
}

bool testOwnerRecoveryRuntimeResumesEveryAuthorityBoundary() {
    uint8_t board_id[16] = {};
    uint8_t recovery_private[32] = {};
    uint8_t recovery_public[65] = {};
    uint8_t recovery_digest[32] = {};
    uint8_t challenge[16] = {};
    fill(board_id, sizeof(board_id), 0x17);
    fill(challenge, sizeof(challenge), 0x57);
    RL_CHECK_EQ(
        CryptoProvider::generateP256KeyPair(
            recovery_private, recovery_public),
        CryptoStatus::Ok);
    RL_CHECK(recoverySpkiDigest(recovery_public, recovery_digest));

    PersistentState original = {};
    fillPairedState(original, board_id);
    memset(original.request_results, 0, sizeof(original.request_results));
    memset(original.lan_operation_results, 0,
           sizeof(original.lan_operation_results));
    memset(original.lan_results, 0, sizeof(original.lan_results));
    MemoryOwnerStateStore state_store;
    AtomicPersistentStore initial_atomic;
    RL_CHECK_EQ(
        initial_atomic.commit(state_store, original), StateCodecStatus::Ok);

    MemoryOwnerRecoveryStore owner_store;
    alignas(OwnerRecoveryRecord)
        uint8_t owner_workspace[kOwnerRecoveryRuntimeWorkspaceBytes] = {};
    OwnerRecoveryRecord initial = {};
    RL_CHECK_EQ(
        initializeOwnerRecovery(board_id, recovery_digest, initial),
        OwnerRecoveryStatus::Advanced);
    RL_CHECK_EQ(
        initializeOwnerRecoveryMirrors(
            owner_store, initial, owner_workspace,
            sizeof(owner_workspace)),
        OwnerRecoveryJournalStatus::Verified);
    OwnerRecoveryRecord window = {};
    RL_CHECK_EQ(
        openOwnerRecoveryWindow(initial, challenge, 90, 70, window),
        OwnerRecoveryStatus::Advanced);
    RL_CHECK_EQ(
        commitOwnerRecoverySuccessor(
            owner_store, initial, window, owner_workspace,
            sizeof(owner_workspace)),
        OwnerRecoveryJournalStatus::Verified);
    RL_CHECK(repairOwnerJournal(
        owner_store, owner_workspace, sizeof(owner_workspace)));
    OwnerRecoveryRequest request = recoveryRequest(window, recovery_public);
    RL_CHECK(signRequest(recovery_private, board_id, request));
    OwnerRecoveryRecord authorized = {};
    RL_CHECK_EQ(
        authorizeOwnerRecovery(window, request, authorized),
        OwnerRecoveryStatus::Advanced);
    RL_CHECK_EQ(
        commitOwnerRecoverySuccessor(
            owner_store, window, authorized, owner_workspace,
            sizeof(owner_workspace)),
        OwnerRecoveryJournalStatus::Verified);
    RL_CHECK(repairOwnerJournal(
        owner_store, owner_workspace, sizeof(owner_workspace)));

    ControllerCredentialAuthority old_controller = {};
    fill(old_controller.credential_id, sizeof(old_controller.credential_id),
         0x22);
    old_controller.key_id = 7;
    old_controller.generation = 11;
    fill(old_controller.proof_key, sizeof(old_controller.proof_key), 0x23);
    ControllerRotationRecord stable = {};
    RL_CHECK_EQ(
        initializeControllerRotation(
            board_id, 70, old_controller, stable),
        ControllerRotationStatus::Advanced);
    MemoryOwnerControllerStore controller_store;
    RL_CHECK_EQ(
        initializeControllerRotationMirrors(
            controller_store, stable, owner_workspace,
            sizeof(owner_workspace)),
        ControllerRotationRecoveryStatus::Verified);

    // Cut after the controller terminal replacement but before the v4 write.
    state_store.fail_next_write = true;
    OwnerRecoveryRuntimeResult runtime = reconcileOwnerRecoveryRuntime(
        owner_store, controller_store, initial_atomic, state_store, original,
        recovery_digest, owner_workspace, sizeof(owner_workspace));
    RL_CHECK_EQ(runtime.status,
                OwnerRecoveryRuntimeStatus::StateCommitFailure);
    ControllerRotationRecovery controller_after_cut =
        recoverControllerRotation(
            controller_store, owner_workspace, sizeof(owner_workspace));
    RL_CHECK_EQ(controller_after_cut.status,
                ControllerRotationRecoveryStatus::Verified);
    RL_CHECK_EQ(controller_after_cut.record.controller_epoch, 71U);

    // A fresh boot reloads the intact old v4 slot and resumes through the
    // already-committed controller terminal without generating a new secret.
    PersistentState rebooted_old = {};
    AtomicPersistentStore reboot_atomic;
    RL_CHECK_EQ(
        reboot_atomic.load(state_store, rebooted_old), StateCodecStatus::Ok);
    RL_CHECK_EQ(rebooted_old.board_epoch, 90U);
    runtime = reconcileOwnerRecoveryRuntime(
        owner_store, controller_store, reboot_atomic, state_store,
        rebooted_old, recovery_digest, owner_workspace,
        sizeof(owner_workspace));
    RL_CHECK_EQ(
        runtime.status,
        OwnerRecoveryRuntimeStatus::AuthorityCommittedRestartRequired);
    RL_CHECK(ownerRecoveredPersistentStateMatches(rebooted_old, authorized));

    // The next boot observes the exact new v4 authority, finalizes/scrubs the
    // owner candidate, and requires one clean-root restart.
    PersistentState rebooted_new = {};
    AtomicPersistentStore finalize_atomic;
    RL_CHECK_EQ(
        finalize_atomic.load(state_store, rebooted_new), StateCodecStatus::Ok);
    runtime = reconcileOwnerRecoveryRuntime(
        owner_store, controller_store, finalize_atomic, state_store,
        rebooted_new, recovery_digest, owner_workspace,
        sizeof(owner_workspace));
    RL_CHECK_EQ(runtime.status,
                OwnerRecoveryRuntimeStatus::FinalizedRestartRequired);

    PersistentState ready_state = {};
    AtomicPersistentStore ready_atomic;
    RL_CHECK_EQ(
        ready_atomic.load(state_store, ready_state), StateCodecStatus::Ok);
    runtime = reconcileOwnerRecoveryRuntime(
        owner_store, controller_store, ready_atomic, state_store,
        ready_state, recovery_digest, owner_workspace,
        sizeof(owner_workspace));
    RL_CHECK_EQ(runtime.status, OwnerRecoveryRuntimeStatus::Ready);
    RL_CHECK_EQ(runtime.record.phase, OwnerRecoveryPhase::Finalized);
    RL_CHECK(ownerRecoveredPersistentStateMatches(ready_state, authorized));

    CryptoProvider::secureZero(recovery_private, sizeof(recovery_private));
    CryptoProvider::secureZero(owner_workspace, sizeof(owner_workspace));
    CryptoProvider::secureZero(&original, sizeof(original));
    CryptoProvider::secureZero(&rebooted_old, sizeof(rebooted_old));
    CryptoProvider::secureZero(&rebooted_new, sizeof(rebooted_new));
    CryptoProvider::secureZero(&ready_state, sizeof(ready_state));
    return true;
}
