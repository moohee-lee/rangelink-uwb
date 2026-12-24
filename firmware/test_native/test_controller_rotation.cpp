#include "test_support.h"

#include <string.h>

#include "rangelink_production/controller_rotation.h"

using namespace rangelink::production;

namespace {

class MemoryRotationStore final : public ControllerRotationBlobStore {
public:
    uint8_t images[2][kControllerRotationRecordBytes] = {};
    size_t lengths[2] = {};
    bool read_fail[2] = {};
    bool drop_next_write = false;
    bool corrupt_next_write = false;

    ControllerRotationStorageStatus readControllerRotationSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1 || read_fail[slot]) {
            return ControllerRotationStorageStatus::IoFailure;
        }
        if (lengths[slot] == 0) return ControllerRotationStorageStatus::Empty;
        if (capacity < lengths[slot]) return ControllerRotationStorageStatus::IoFailure;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return ControllerRotationStorageStatus::Ok;
    }

    ControllerRotationStorageStatus writeControllerRotationSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1 || input == nullptr || length != kControllerRotationRecordBytes) {
            return ControllerRotationStorageStatus::IoFailure;
        }
        if (drop_next_write) {
            drop_next_write = false;
            return ControllerRotationStorageStatus::Ok;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        if (corrupt_next_write) {
            corrupt_next_write = false;
            images[slot][100] ^= 1U;
        }
        return ControllerRotationStorageStatus::Ok;
    }
};

bool authorityExactForTest(
    const ControllerAuthorityStateView &left,
    const ControllerAuthorityStateView &right
) {
    return left.paired == right.paired &&
        (!left.paired ||
         (left.controller_epoch == right.controller_epoch &&
          memcmp(left.board_id, right.board_id, sizeof(left.board_id)) == 0 &&
          left.active.key_id == right.active.key_id &&
          left.active.generation == right.active.generation &&
          memcmp(left.active.credential_id, right.active.credential_id,
                 sizeof(left.active.credential_id)) == 0 &&
          memcmp(left.active.proof_key, right.active.proof_key,
                 sizeof(left.active.proof_key)) == 0));
}

class MemoryAuthorityStateStore final : public ControllerAuthorityStateStore {
public:
    ControllerAuthorityStateView view = {};
    bool fail_load = false;
    bool fail_next_commit = false;
    uint32_t commits = 0;

    ControllerAuthorityStateStatus loadControllerAuthority(
        ControllerAuthorityStateView &output
    ) override {
        if (fail_load) return ControllerAuthorityStateStatus::StorageFailure;
        output = view;
        return ControllerAuthorityStateStatus::Ok;
    }

    ControllerAuthorityStateStatus commitControllerAuthority(
        const ControllerAuthorityStateView &expected,
        const ControllerAuthorityStateView &candidate
    ) override {
        if (!authorityExactForTest(view, expected)) {
            return ControllerAuthorityStateStatus::Conflict;
        }
        if (fail_next_commit) {
            fail_next_commit = false;
            return ControllerAuthorityStateStatus::StorageFailure;
        }
        view = candidate;
        ++commits;
        return ControllerAuthorityStateStatus::Ok;
    }
};

void fillRotation(uint8_t *value, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        value[index] = static_cast<uint8_t>(seed + index * 5U);
    }
}

ControllerCredentialAuthority credential(
    uint8_t seed,
    uint32_t key_id,
    uint64_t generation
) {
    ControllerCredentialAuthority value = {};
    fillRotation(value.credential_id, sizeof(value.credential_id), seed);
    value.key_id = key_id;
    value.generation = generation;
    fillRotation(value.proof_key, sizeof(value.proof_key), seed + 1U);
    return value;
}

ControllerChallengeBinding bindingFor(
    const ControllerRotationRecord &record,
    const ControllerCredentialAuthority &authority,
    uint8_t seed
) {
    ControllerChallengeBinding binding = {};
    memcpy(binding.board_id, record.board_id, sizeof(binding.board_id));
    memcpy(
        binding.credential_id,
        authority.credential_id,
        sizeof(binding.credential_id)
    );
    binding.key_id = authority.key_id;
    binding.board_epoch = record.controller_epoch;
    binding.credential_generation = authority.generation;
    fillRotation(binding.session_nonce, sizeof(binding.session_nonce), seed);
    fillRotation(binding.message_id, sizeof(binding.message_id), seed + 2U);
    fillRotation(binding.tls_leaf_sha256, sizeof(binding.tls_leaf_sha256), seed + 3U);
    fillRotation(
        binding.request_transcript_sha256,
        sizeof(binding.request_transcript_sha256),
        seed + 4U
    );
    return binding;
}

bool proofFor(
    const ControllerCredentialAuthority &authority,
    const ControllerChallengeBinding &binding,
    uint8_t output[32]
) {
    return computeControllerChallengeProof(
        authority.proof_key, binding, output
    ) == ControllerChallengeStatus::Ok;
}

} // namespace

bool testControllerRotationProofBeforeCommitLifecycle() {
    uint8_t board_id[16] = {};
    fillRotation(board_id, sizeof(board_id), 0x11);
    const ControllerCredentialAuthority old_authority = credential(0x21, 10, 1);
    const ControllerCredentialAuthority new_authority = credential(0x41, 11, 2);
    ControllerRotationRecord current = {};
    RL_CHECK_EQ(
        initializeControllerRotation(board_id, 77, old_authority, current),
        ControllerRotationStatus::Advanced
    );
    RL_CHECK(controllerCredentialMayAuthenticate(current, old_authority));
    RL_CHECK(!controllerCredentialMayAuthenticate(current, new_authority));

    ControllerRotationRequest request = {};
    uint8_t rotation_id[16] = {};
    fillRotation(rotation_id, sizeof(rotation_id), 0x61);
    RL_CHECK_EQ(
        buildControllerRotationRequest(
            current, rotation_id, new_authority.credential_id,
            new_authority.key_id, new_authority.generation, request),
        ControllerRotationStatus::Advanced
    );
    ControllerCredentialAuthority derived_new = new_authority;
    memcpy(derived_new.proof_key, request.candidate.proof_key,
           sizeof(derived_new.proof_key));
    ControllerChallengeBinding active_binding = bindingFor(
        current, old_authority, 0x31
    );
    uint8_t active_proof[32] = {};
    RL_CHECK(proofFor(old_authority, active_binding, active_proof));
    ControllerRotationRecord prepared = {};
    RL_CHECK_EQ(
        prepareControllerRotation(
            current, active_binding, active_proof, request, prepared
        ),
        ControllerRotationStatus::Advanced
    );
    RL_CHECK_EQ(prepared.phase, ControllerRotationPhase::Prepared);
    RL_CHECK(controllerCredentialMayAuthenticate(prepared, old_authority));
    RL_CHECK(!controllerCredentialMayAuthenticate(prepared, new_authority));

    ControllerRotationRecord repeated = {};
    RL_CHECK_EQ(
        prepareControllerRotation(
            prepared, active_binding, active_proof, request, repeated
        ),
        ControllerRotationStatus::Idempotent
    );
    RL_CHECK(memcmp(&repeated, &prepared, sizeof(prepared)) == 0);
    ControllerRotationRequest conflicting = request;
    conflicting.rotation_hash[0] ^= 1U;
    RL_CHECK_EQ(
        prepareControllerRotation(
            prepared, active_binding, active_proof, conflicting, repeated
        ),
        ControllerRotationStatus::TransactionConflict
    );
    active_proof[0] ^= 1U;
    RL_CHECK_EQ(
        prepareControllerRotation(
            prepared, active_binding, active_proof, request, repeated
        ),
        ControllerRotationStatus::AuthenticationFailure
    );
    active_proof[0] ^= 1U;

    ControllerChallengeBinding prepared_binding = bindingFor(
        prepared, derived_new, 0x51
    );
    uint8_t prepared_proof[32] = {};
    RL_CHECK(proofFor(derived_new, prepared_binding, prepared_proof));
    ControllerRotationRecord proven = {};
    RL_CHECK_EQ(
        provePreparedController(
            prepared, prepared_binding, prepared_proof, proven
        ),
        ControllerRotationStatus::Advanced
    );
    RL_CHECK_EQ(proven.phase, ControllerRotationPhase::NewProven);
    RL_CHECK(controllerCredentialMayAuthenticate(proven, old_authority));
    RL_CHECK(!controllerCredentialMayAuthenticate(proven, derived_new));

    ControllerRotationRecord committed = {};
    RL_CHECK_EQ(
        commitControllerRotation(proven, committed),
        ControllerRotationStatus::Advanced
    );
    RL_CHECK_EQ(committed.phase, ControllerRotationPhase::Committed);
    RL_CHECK(!controllerCredentialMayAuthenticate(committed, old_authority));
    RL_CHECK(controllerCredentialMayAuthenticate(committed, derived_new));
    RL_CHECK(memcmp(&committed.retiring, &old_authority, sizeof(old_authority)) == 0);

    ControllerRotationRecord finalized = {};
    RL_CHECK_EQ(
        finalizeControllerRotation(committed, finalized),
        ControllerRotationStatus::Advanced
    );
    RL_CHECK_EQ(finalized.phase, ControllerRotationPhase::Finalized);
    RL_CHECK(controllerCredentialMayAuthenticate(finalized, derived_new));
    ControllerCredentialAuthority zero = {};
    RL_CHECK(memcmp(&finalized.retiring, &zero, sizeof(zero)) == 0);
    RL_CHECK(memcmp(finalized.terminal_rotation_id,
                    request.rotation_id, sizeof(request.rotation_id)) == 0);

    // A terminal status retry remains authenticated by the new active
    // generation and never resurrects the retired credential.
    ControllerChallengeBinding terminal_binding = bindingFor(
        finalized, derived_new, 0x81
    );
    uint8_t terminal_proof[32] = {};
    RL_CHECK(proofFor(derived_new, terminal_binding, terminal_proof));
    RL_CHECK_EQ(
        prepareControllerRotation(
            finalized, terminal_binding, terminal_proof, request, repeated
        ),
        ControllerRotationStatus::Idempotent
    );
    RL_CHECK(memcmp(&repeated, &finalized, sizeof(finalized)) == 0);
    terminal_proof[0] ^= 1U;
    RL_CHECK_EQ(
        prepareControllerRotation(
            finalized, terminal_binding, terminal_proof, request, repeated
        ),
        ControllerRotationStatus::AuthenticationFailure
    );

    CryptoProvider::secureZero(active_proof, sizeof(active_proof));
    CryptoProvider::secureZero(prepared_proof, sizeof(prepared_proof));
    CryptoProvider::secureZero(terminal_proof, sizeof(terminal_proof));
    CryptoProvider::secureZero(&current, sizeof(current));
    CryptoProvider::secureZero(&prepared, sizeof(prepared));
    CryptoProvider::secureZero(&proven, sizeof(proven));
    CryptoProvider::secureZero(&committed, sizeof(committed));
    CryptoProvider::secureZero(&finalized, sizeof(finalized));
    return true;
}

bool testControllerRotationAtomicRecoveryAndPowerCuts() {
    uint8_t board_id[16] = {};
    fillRotation(board_id, sizeof(board_id), 0x12);
    const ControllerCredentialAuthority old_authority = credential(0x22, 20, 1);
    const ControllerCredentialAuthority new_authority = credential(0x42, 21, 2);
    ControllerRotationRecord stable = {};
    RL_CHECK_EQ(
        initializeControllerRotation(board_id, 88, old_authority, stable),
        ControllerRotationStatus::Advanced
    );
    MemoryRotationStore store;
    alignas(ControllerRotationRecord)
        uint8_t workspace[kControllerRotationWorkspaceBytes] = {};
    alignas(ControllerRotationRecord)
        uint8_t misaligned_workspace[kControllerRotationWorkspaceBytes + 1] = {};
    RL_CHECK_EQ(
        recoverControllerRotation(
            store, misaligned_workspace + 1, kControllerRotationWorkspaceBytes
        ).status,
        ControllerRotationRecoveryStatus::InvalidArgument
    );
    RL_CHECK_EQ(
        initializeControllerRotationMirrors(
            store, stable, workspace, sizeof(workspace)
        ),
        ControllerRotationRecoveryStatus::Verified
    );
    ControllerRotationRecovery recovered = recoverControllerRotation(
        store, workspace, sizeof(workspace)
    );
    RL_CHECK_EQ(recovered.status, ControllerRotationRecoveryStatus::Verified);

    ControllerRotationRequest request = {};
    fillRotation(request.rotation_id, sizeof(request.rotation_id), 0x62);
    request.candidate = new_authority;
    RL_CHECK_EQ(
        computeControllerRotationHash(stable, request, request.rotation_hash),
        ControllerRotationStatus::Advanced
    );
    ControllerChallengeBinding old_binding = bindingFor(stable, old_authority, 0x32);
    uint8_t old_proof[32] = {};
    RL_CHECK(proofFor(old_authority, old_binding, old_proof));
    ControllerRotationRecord prepared = {};
    RL_CHECK_EQ(
        prepareControllerRotation(
            stable, old_binding, old_proof, request, prepared
        ),
        ControllerRotationStatus::Advanced
    );

    // A dropped/torn successor never displaces the complete stable authority.
    store.drop_next_write = true;
    RL_CHECK_EQ(
        commitControllerRotationSuccessor(
            store, stable, prepared, workspace, sizeof(workspace)
        ),
        ControllerRotationRecoveryStatus::ReadbackFailure
    );
    recovered = recoverControllerRotation(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, ControllerRotationRecoveryStatus::Verified);
    RL_CHECK(controllerCredentialMayAuthenticate(recovered.record, old_authority));

    RL_CHECK_EQ(
        commitControllerRotationSuccessor(
            store, stable, prepared, workspace, sizeof(workspace)
        ),
        ControllerRotationRecoveryStatus::Verified
    );
    recovered = recoverControllerRotation(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, ControllerRotationRecoveryStatus::RepairRequired);
    RL_CHECK_EQ(recovered.record.phase, ControllerRotationPhase::Prepared);
    RL_CHECK_EQ(
        repairControllerRotationMirror(
            store, recovered, workspace, sizeof(workspace)
        ),
        ControllerRotationRecoveryStatus::Verified
    );

    ControllerChallengeBinding new_binding = bindingFor(prepared, new_authority, 0x52);
    uint8_t new_proof[32] = {};
    RL_CHECK(proofFor(new_authority, new_binding, new_proof));
    ControllerRotationRecord proven = {};
    RL_CHECK_EQ(
        provePreparedController(prepared, new_binding, new_proof, proven),
        ControllerRotationStatus::Advanced
    );
    ControllerRotationRecord committed = {};
    ControllerRotationRecord finalized = {};
    RL_CHECK_EQ(commitControllerRotation(proven, committed),
                ControllerRotationStatus::Advanced);
    RL_CHECK_EQ(finalizeControllerRotation(committed, finalized),
                ControllerRotationStatus::Advanced);

    const ControllerRotationRecord *chain[] = {&proven, &committed, &finalized};
    const ControllerRotationRecord *previous = &prepared;
    for (const ControllerRotationRecord *next : chain) {
        RL_CHECK_EQ(
            commitControllerRotationSuccessor(
                store, *previous, *next, workspace, sizeof(workspace)
            ),
            ControllerRotationRecoveryStatus::Verified
        );
        recovered = recoverControllerRotation(store, workspace, sizeof(workspace));
        RL_CHECK_EQ(recovered.status, ControllerRotationRecoveryStatus::RepairRequired);
        RL_CHECK_EQ(recovered.record.phase, next->phase);
        RL_CHECK_EQ(
            repairControllerRotationMirror(
                store, recovered, workspace, sizeof(workspace)
            ),
            ControllerRotationRecoveryStatus::Verified
        );
        previous = next;
    }
    recovered = recoverControllerRotation(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, ControllerRotationRecoveryStatus::Verified);
    RL_CHECK(controllerCredentialMayAuthenticate(recovered.record, new_authority));
    RL_CHECK(!controllerCredentialMayAuthenticate(recovered.record, old_authority));

    // A same-generation alternative and an unknown schema are never selected.
    ControllerRotationRecord divergent = finalized;
    divergent.active.proof_key[0] ^= 1U;
    RL_CHECK_EQ(
        encodeControllerRotationRecord(
            divergent, store.images[1], sizeof(store.images[1])
        ),
        ControllerRotationRecoveryStatus::Verified
    );
    store.lengths[1] = kControllerRotationRecordBytes;
    recovered = recoverControllerRotation(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(
        recovered.status,
        ControllerRotationRecoveryStatus::DivergentGeneration
    );
    memcpy(store.images[1], store.images[0], kControllerRotationRecordBytes);
    store.images[1][4] = 0;
    store.images[1][5] = 2;
    recovered = recoverControllerRotation(store, workspace, sizeof(workspace));
    RL_CHECK_EQ(recovered.status, ControllerRotationRecoveryStatus::FutureSchema);

    CryptoProvider::secureZero(old_proof, sizeof(old_proof));
    CryptoProvider::secureZero(new_proof, sizeof(new_proof));
    CryptoProvider::secureZero(workspace, sizeof(workspace));
    return true;
}

bool testControllerRotationRuntimeReconcilesCommittedAuthority() {
    const ControllerCredentialAuthority old_authority = credential(0x25, 30, 1);
    const ControllerCredentialAuthority new_authority = credential(0x45, 31, 2);
    MemoryAuthorityStateStore authority_store;
    authority_store.view.paired = true;
    fillRotation(authority_store.view.board_id,
                 sizeof(authority_store.view.board_id), 0x15);
    authority_store.view.controller_epoch = 99;
    authority_store.view.active = old_authority;
    MemoryRotationStore journal;
    alignas(ControllerRotationRecord)
        uint8_t workspace[kControllerRotationRuntimeWorkspaceBytes] = {};
    alignas(ControllerRotationRecord)
        uint8_t misaligned_workspace[
            kControllerRotationRuntimeWorkspaceBytes + 1] = {};
    RL_CHECK_EQ(
        reconcileControllerRotationRuntime(
            journal, authority_store, misaligned_workspace + 1,
            kControllerRotationRuntimeWorkspaceBytes
        ).status,
        ControllerRotationRuntimeStatus::InvalidArgument
    );

    ControllerRotationRuntimeResult runtime = reconcileControllerRotationRuntime(
        journal, authority_store, workspace, sizeof(workspace));
    RL_CHECK_EQ(runtime.status, ControllerRotationRuntimeStatus::Initialized);
    RL_CHECK_EQ(runtime.record.phase, ControllerRotationPhase::Stable);

    ControllerRotationRequest request = {};
    fillRotation(request.rotation_id, sizeof(request.rotation_id), 0x65);
    request.candidate = new_authority;
    RL_CHECK_EQ(
        computeControllerRotationHash(runtime.record, request, request.rotation_hash),
        ControllerRotationStatus::Advanced
    );
    ControllerChallengeBinding old_binding = bindingFor(
        runtime.record, old_authority, 0x35);
    uint8_t old_proof[32] = {};
    RL_CHECK(proofFor(old_authority, old_binding, old_proof));
    ControllerRotationRecord prepared = {};
    RL_CHECK_EQ(
        prepareControllerRotation(
            runtime.record, old_binding, old_proof, request, prepared),
        ControllerRotationStatus::Advanced
    );
    ControllerChallengeBinding new_binding = bindingFor(
        prepared, new_authority, 0x55);
    uint8_t new_proof[32] = {};
    RL_CHECK(proofFor(new_authority, new_binding, new_proof));
    ControllerRotationRecord proven = {};
    RL_CHECK_EQ(
        provePreparedController(prepared, new_binding, new_proof, proven),
        ControllerRotationStatus::Advanced
    );
    ControllerRotationRecord committed = {};
    RL_CHECK_EQ(
        commitControllerRotation(proven, committed),
        ControllerRotationStatus::Advanced
    );

    const ControllerRotationRecord chain[] = {prepared, proven, committed};
    ControllerRotationRecord previous = runtime.record;
    for (const ControllerRotationRecord &next : chain) {
        RL_CHECK_EQ(
            commitControllerRotationSuccessor(
                journal, previous, next, workspace, sizeof(workspace)),
            ControllerRotationRecoveryStatus::Verified
        );
        ControllerRotationRecovery recovery = recoverControllerRotation(
            journal, workspace, sizeof(workspace));
        RL_CHECK_EQ(
            recovery.status, ControllerRotationRecoveryStatus::RepairRequired);
        RL_CHECK_EQ(
            repairControllerRotationMirror(
                journal, recovery, workspace, sizeof(workspace)),
            ControllerRotationRecoveryStatus::Verified
        );
        previous = next;
    }

    // The journal crossed the authorization boundary first. A failed role-state
    // commit leaves the old state intact and a sticky Committed journal.
    authority_store.fail_next_commit = true;
    runtime = reconcileControllerRotationRuntime(
        journal, authority_store, workspace, sizeof(workspace));
    RL_CHECK_EQ(
        runtime.status,
        ControllerRotationRuntimeStatus::AuthorityCommitFailure);
    RL_CHECK_EQ(authority_store.view.active.key_id, old_authority.key_id);
    ControllerRotationRecovery sticky = recoverControllerRotation(
        journal, workspace, sizeof(workspace));
    RL_CHECK_EQ(sticky.status, ControllerRotationRecoveryStatus::Verified);
    RL_CHECK_EQ(sticky.record.phase, ControllerRotationPhase::Committed);

    // Retry commits/readbacks the new authority, then finalizes and repairs.
    runtime = reconcileControllerRotationRuntime(
        journal, authority_store, workspace, sizeof(workspace));
    RL_CHECK_EQ(
        runtime.status,
        ControllerRotationRuntimeStatus::ReconciledCommitted);
    RL_CHECK_EQ(runtime.record.phase, ControllerRotationPhase::Finalized);
    RL_CHECK_EQ(authority_store.commits, 1U);
    RL_CHECK_EQ(authority_store.view.active.key_id, new_authority.key_id);
    RL_CHECK(controllerCredentialMayAuthenticate(runtime.record, new_authority));
    RL_CHECK(!controllerCredentialMayAuthenticate(runtime.record, old_authority));

    runtime = reconcileControllerRotationRuntime(
        journal, authority_store, workspace, sizeof(workspace));
    RL_CHECK_EQ(runtime.status, ControllerRotationRuntimeStatus::Ready);
    RL_CHECK_EQ(authority_store.commits, 1U);

    CryptoProvider::secureZero(old_proof, sizeof(old_proof));
    CryptoProvider::secureZero(new_proof, sizeof(new_proof));
    CryptoProvider::secureZero(workspace, sizeof(workspace));
    return true;
}


bool testPhysicalControllerReplacementPowerRecovery() {
    MemoryAuthorityStateStore authority;
    authority.view.paired = true;
    fillRotation(authority.view.board_id, 16, 0x12);
    authority.view.controller_epoch = 99;
    authority.view.active = credential(0x25, 30, 1);
    MemoryRotationStore journal;
    alignas(ControllerRotationRecord) uint8_t workspace[kControllerRotationRuntimeWorkspaceBytes] = {};
    auto runtime = reconcileControllerRotationRuntime(journal, authority, workspace, sizeof(workspace));
    RL_CHECK_EQ(runtime.status, ControllerRotationRuntimeStatus::Initialized);
    const auto old = authority.view.active;
    ControllerRotationRequest request = {};
    fillRotation(request.rotation_id, 16, 0x65);
    request.candidate = credential(0x45, 31, 2);
    RL_CHECK_EQ(computeControllerRotationHash(runtime.record, request, request.rotation_hash), ControllerRotationStatus::Advanced);
    ControllerRotationRecord candidate = {};
    RL_CHECK_EQ(commitPhysicalControllerReplacement(runtime.record, request, candidate), ControllerRotationStatus::Advanced);
    RL_CHECK_EQ(candidate.phase, ControllerRotationPhase::PhysicalCommitted);
    RL_CHECK(controllerRotationSuccessorValid(runtime.record, candidate));
    journal.drop_next_write = true;
    RL_CHECK(commitControllerRotationSuccessor(journal, runtime.record, candidate, workspace, sizeof(workspace)) != ControllerRotationRecoveryStatus::Verified);
    auto retry = reconcileControllerRotationRuntime(journal, authority, workspace, sizeof(workspace));
    RL_CHECK_EQ(retry.status, ControllerRotationRuntimeStatus::Ready);
    RL_CHECK(controllerCredentialMayAuthenticate(retry.record, old));
    RL_CHECK_EQ(commitControllerRotationSuccessor(journal, runtime.record, candidate, workspace, sizeof(workspace)), ControllerRotationRecoveryStatus::Verified);
    authority.fail_next_commit = true;
    retry = reconcileControllerRotationRuntime(journal, authority, workspace, sizeof(workspace));
    RL_CHECK_EQ(retry.status, ControllerRotationRuntimeStatus::AuthorityCommitFailure);
    retry = reconcileControllerRotationRuntime(journal, authority, workspace, sizeof(workspace));
    RL_CHECK_EQ(retry.status, ControllerRotationRuntimeStatus::ReconciledCommitted);
    RL_CHECK_EQ(retry.record.phase, ControllerRotationPhase::Finalized);
    RL_CHECK(!controllerCredentialMayAuthenticate(retry.record, old));
    RL_CHECK(controllerCredentialMayAuthenticate(retry.record, request.candidate));
    retry = reconcileControllerRotationRuntime(journal, authority, workspace, sizeof(workspace));
    RL_CHECK_EQ(retry.status, ControllerRotationRuntimeStatus::Ready);
    RL_CHECK_EQ(authority.commits, 1U);
    return true;
}
