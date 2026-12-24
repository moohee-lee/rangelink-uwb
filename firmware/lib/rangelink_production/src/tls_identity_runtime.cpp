#include "rangelink_production/tls_identity_runtime.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

struct TlsIdentityRuntimeWorkingSet {
    TlsIdentityRotationRecovery recovery;
    TlsIdentityRotationRecord next;
    TlsIdentityDescriptor active;
};

constexpr size_t kRuntimeWorkingOffset =
    (kTlsIdentityRotationWorkspaceBytes +
     alignof(TlsIdentityRuntimeWorkingSet) - 1U) &
    ~(alignof(TlsIdentityRuntimeWorkingSet) - 1U);

static_assert(
    kRuntimeWorkingOffset + sizeof(TlsIdentityRuntimeWorkingSet) <=
        kTlsIdentityRuntimeWorkspaceBytes,
    "TLS identity runtime workspace contract is too small");
static_assert(
    alignof(TlsIdentityRuntimeWorkingSet) <= alignof(TlsIdentityRotationRecord),
    "TLS identity runtime workspace base alignment is insufficient");

TlsIdentityRuntimeWorkingSet *runtimeWorking(
    uint8_t *workspace,
    size_t capacity
) {
    if (workspace == nullptr || capacity < kTlsIdentityRuntimeWorkspaceBytes ||
        reinterpret_cast<uintptr_t>(workspace) %
                alignof(TlsIdentityRuntimeWorkingSet) != 0) {
        return nullptr;
    }
    return reinterpret_cast<TlsIdentityRuntimeWorkingSet *>(
        workspace + kRuntimeWorkingOffset);
}

class RuntimeWorkingGuard {
public:
    explicit RuntimeWorkingGuard(TlsIdentityRuntimeWorkingSet &working)
        : working_(working) {
        CryptoProvider::secureZero(&working_, sizeof(working_));
    }
    ~RuntimeWorkingGuard() {
        CryptoProvider::secureZero(&working_, sizeof(working_));
    }
    RuntimeWorkingGuard(const RuntimeWorkingGuard &) = delete;
    RuntimeWorkingGuard &operator=(const RuntimeWorkingGuard &) = delete;

private:
    TlsIdentityRuntimeWorkingSet &working_;
};

bool descriptorMaterialEqual(
    const TlsIdentityDescriptor &left,
    const TlsIdentityDescriptor &right
) {
    return left.not_before_epoch_ms == right.not_before_epoch_ms &&
        left.not_after_epoch_ms == right.not_after_epoch_ms &&
        CryptoProvider::constantTimeEqual(
            left.certificate_sha256, right.certificate_sha256, 32) &&
        CryptoProvider::constantTimeEqual(left.spki_sha256, right.spki_sha256, 32) &&
        CryptoProvider::constantTimeEqual(
            left.private_key_sha256, right.private_key_sha256, 32);
}

TlsIdentityRuntimeStatus commitRecord(
    TlsIdentityRotationBlobStore &store,
    TlsIdentityRotationRecord &record,
    const TlsIdentityRotationRecord &candidate,
    uint8_t *workspace,
    size_t capacity,
    TlsIdentityRotationRecovery &recovered
) {
    if (commitTlsIdentityRotationSuccessor(
            store, record, candidate, workspace, capacity) !=
        TlsIdentityRotationRecoveryStatus::Verified) {
        return TlsIdentityRuntimeStatus::StorageFailure;
    }
    (void)recoverTlsIdentityRotationInto(
        store, workspace, capacity, recovered);
    if (recovered.status == TlsIdentityRotationRecoveryStatus::RepairRequired) {
        if (repairTlsIdentityRotationMirror(
                store, recovered, workspace, capacity) !=
            TlsIdentityRotationRecoveryStatus::Verified) {
            CryptoProvider::secureZero(&recovered, sizeof(recovered));
            return TlsIdentityRuntimeStatus::StorageFailure;
        }
        (void)recoverTlsIdentityRotationInto(
            store, workspace, capacity, recovered);
    }
    const bool exact =
        recovered.status == TlsIdentityRotationRecoveryStatus::Verified &&
        tlsIdentityRotationRecordsEqual(recovered.record, candidate);
    if (exact) record = recovered.record;
    return exact ? TlsIdentityRuntimeStatus::Advanced
                 : TlsIdentityRuntimeStatus::StorageFailure;
}

TlsIdentityRuntimeResult result(
    TlsIdentityRuntimeStatus status,
    const TlsIdentityRotationRecord *record = nullptr
) {
    TlsIdentityRuntimeResult output = {};
    output.status = status;
    if (record != nullptr) output.record = *record;
    return output;
}

TlsIdentityRuntimeStatus finishResult(
    TlsIdentityRuntimeResult &output,
    TlsIdentityRuntimeStatus status,
    const TlsIdentityRotationRecord *record = nullptr
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    output.status = status;
    if (record != nullptr) output.record = *record;
    return status;
}

} // namespace

TlsIdentityRuntimeStatus reconcileTlsIdentityRuntimeInto(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityActiveStateStore &active_store,
    uint8_t *rotation_workspace,
    size_t rotation_workspace_capacity,
    TlsIdentityCredential &credential_work,
    uint8_t *credential_workspace,
    size_t credential_workspace_capacity,
    TlsIdentityRuntimeResult &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
    TlsIdentityRuntimeWorkingSet *working = runtimeWorking(
        rotation_workspace, rotation_workspace_capacity);
    if (working == nullptr || credential_workspace == nullptr) {
        return finishResult(output, TlsIdentityRuntimeStatus::InvalidArgument);
    }
    RuntimeWorkingGuard guard(*working);
    (void)recoverTlsIdentityRotationInto(
        rotation_store, rotation_workspace, rotation_workspace_capacity,
        working->recovery);
    TlsIdentityRotationRecovery &recovered = working->recovery;
    if (recovered.status == TlsIdentityRotationRecoveryStatus::RepairRequired) {
        if (repairTlsIdentityRotationMirror(
                rotation_store, recovered, rotation_workspace,
                rotation_workspace_capacity) !=
            TlsIdentityRotationRecoveryStatus::Verified) {
            CryptoProvider::secureZero(&recovered, sizeof(recovered));
            return finishResult(output, TlsIdentityRuntimeStatus::StorageFailure);
        }
        (void)recoverTlsIdentityRotationInto(
            rotation_store, rotation_workspace, rotation_workspace_capacity,
            recovered);
    }
    if (recovered.status != TlsIdentityRotationRecoveryStatus::Verified) {
        const TlsIdentityRuntimeStatus status =
            recovered.status == TlsIdentityRotationRecoveryStatus::Absent
                ? TlsIdentityRuntimeStatus::InvalidState
                : TlsIdentityRuntimeStatus::Quarantined;
        CryptoProvider::secureZero(&recovered, sizeof(recovered));
        return finishResult(output, status);
    }
    TlsIdentityDescriptor &active = working->active;
    if (active_store.loadActiveTlsIdentity(active) !=
        TlsIdentityActiveStateStatus::Ok) {
        CryptoProvider::secureZero(&recovered, sizeof(recovered));
        return finishResult(output, TlsIdentityRuntimeStatus::StorageFailure);
    }
    TlsIdentityRotationRecord &record = recovered.record;

    const bool active_is_old = descriptorMaterialEqual(active, record.active);
    const bool activation_prepared =
        record.phase == TlsIdentityRotationPhase::NewAuthenticated &&
        record.grace_deadline_epoch_ms != 0;
    const bool active_is_candidate = activation_prepared &&
        descriptorMaterialEqual(active, record.prepared);
    if (!active_is_old && !active_is_candidate) {
        CryptoProvider::secureZero(&active, sizeof(active));
        return finishResult(output, TlsIdentityRuntimeStatus::AuthorityMismatch);
    }
    const TlsIdentityDescriptor &served = active_is_candidate
        ? record.prepared : record.active;
    TlsIdentityCredentialStatus loaded = loadTlsIdentityCredential(
        credential_store, static_cast<uint8_t>(served.generation & 1U),
        served, credential_work, credential_workspace,
        credential_workspace_capacity);
    const bool candidate_required = active_is_old &&
        (record.phase == TlsIdentityRotationPhase::StagedNew ||
         record.phase == TlsIdentityRotationPhase::ProbeNew ||
         record.phase == TlsIdentityRotationPhase::NewAuthenticated);
    if (loaded == TlsIdentityCredentialStatus::Ok && candidate_required) {
        CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
        loaded = loadTlsIdentityCredential(
            credential_store,
            static_cast<uint8_t>(record.prepared.generation & 1U),
            record.prepared, credential_work, credential_workspace,
            credential_workspace_capacity);
    }
    if (loaded != TlsIdentityCredentialStatus::Ok) {
        CryptoProvider::secureZero(&active, sizeof(active));
        CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
        return finishResult(output, TlsIdentityRuntimeStatus::CredentialRejected);
    }
    // ActiveOld and Finalized are quiescent: only the active generation may
    // retain credential material.  The other slot is derivable from generation
    // parity even after a terminal record has scrubbed `retiring`.  This makes
    // both a cut after journal-finalize/before erase and a cut after staging a
    // credential/before journal commit recoverable and idempotent on boot.
    if (record.phase == TlsIdentityRotationPhase::ActiveOld ||
        record.phase == TlsIdentityRotationPhase::Finalized) {
        const uint8_t inactive_slot = static_cast<uint8_t>(
            (record.active.generation & 1U) ^ 1U);
        if (credential_store.eraseTlsIdentityCredentialSlot(inactive_slot) !=
                TlsIdentityCredentialStatus::Ok) {
            CryptoProvider::secureZero(&active, sizeof(active));
            CryptoProvider::secureZero(
                &credential_work, sizeof(credential_work));
            return finishResult(
                output, TlsIdentityRuntimeStatus::CleanupPending);
        }
    }
    if (activation_prepared && active_is_old) {
        // Authorization and the grace deadline were durably committed before
        // the v4 active-root CAS.  A power cut in that narrow window must not
        // deadlock boot behind a LAN listener that cannot start.  Complete the
        // already-authorized one-way CAS from the readback-verified candidate,
        // then promote the journal to GraceOld before serving any socket.
        if (active_store.commitActiveTlsIdentity(
                record.active, credential_work) !=
                TlsIdentityActiveStateStatus::Ok) {
            CryptoProvider::secureZero(&active, sizeof(active));
            CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
            return finishResult(output, TlsIdentityRuntimeStatus::StorageFailure);
        }
        if (recoverActivatedTlsIdentityGrace(record, working->next) !=
                TlsIdentityRotationStatus::Advanced ||
            commitRecord(rotation_store, record, working->next,
                         rotation_workspace,
                         rotation_workspace_capacity, recovered) !=
                TlsIdentityRuntimeStatus::Advanced) {
            CryptoProvider::secureZero(&active, sizeof(active));
            CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
            return finishResult(output, TlsIdentityRuntimeStatus::StorageFailure);
        }
    } else if (active_is_candidate) {
        if (recoverActivatedTlsIdentityGrace(record, working->next) !=
                TlsIdentityRotationStatus::Advanced ||
            commitRecord(rotation_store, record, working->next,
                         rotation_workspace,
                         rotation_workspace_capacity, recovered) !=
                TlsIdentityRuntimeStatus::Advanced) {
            CryptoProvider::secureZero(&active, sizeof(active));
            CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
            return finishResult(output, TlsIdentityRuntimeStatus::StorageFailure);
        }
    }
    CryptoProvider::secureZero(&active, sizeof(active));
    CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
    return finishResult(output, TlsIdentityRuntimeStatus::Ready, &record);
}

TlsIdentityRuntimeResult reconcileTlsIdentityRuntime(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityActiveStateStore &active_store,
    uint8_t *rotation_workspace,
    size_t rotation_workspace_capacity,
    TlsIdentityCredential &credential_work,
    uint8_t *credential_workspace,
    size_t credential_workspace_capacity
) {
    TlsIdentityRuntimeResult output = result(
        TlsIdentityRuntimeStatus::InvalidArgument);
    (void)reconcileTlsIdentityRuntimeInto(
        rotation_store, credential_store, active_store,
        rotation_workspace, rotation_workspace_capacity, credential_work,
        credential_workspace, credential_workspace_capacity, output);
    return output;
}

TlsIdentityRuntimeStatus stageTlsIdentityRuntime(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityMaterialVerifier &material_verifier,
    TlsIdentityRotationRecord &record,
    const TlsIdentityWrappedCredential &wrapped,
    const uint8_t board_identity_private_key[32],
    const uint8_t vendor_public_key[65],
    uint8_t *rotation_workspace,
    size_t rotation_workspace_capacity,
    TlsIdentityCredential &credential_work,
    uint8_t *credential_workspace,
    size_t credential_workspace_capacity
) {
    CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
    TlsIdentityRuntimeWorkingSet *working = runtimeWorking(
        rotation_workspace, rotation_workspace_capacity);
    if (working == nullptr) return TlsIdentityRuntimeStatus::InvalidArgument;
    RuntimeWorkingGuard guard(*working);
    if (unwrapTlsIdentityCredential(
            wrapped, board_identity_private_key, credential_work) !=
            TlsIdentityPackageStatus::Ok) {
        return TlsIdentityRuntimeStatus::AuthenticationFailure;
    }
    const bool material_valid =
        material_verifier.verifyTlsIdentityMaterial(credential_work);
    const TlsIdentityRotationStatus staged_status = stageTlsIdentityRotation(
        record, wrapped.manifest, vendor_public_key, material_valid,
        working->next);
    if (staged_status != TlsIdentityRotationStatus::Advanced) {
        CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
        return material_valid ? TlsIdentityRuntimeStatus::AuthenticationFailure
                              : TlsIdentityRuntimeStatus::CredentialRejected;
    }
    const uint8_t candidate_slot = static_cast<uint8_t>(
        credential_work.descriptor.generation & 1U);
    const TlsIdentityCredentialStatus stored =
        writeTlsIdentityCredentialWithReadback(
            credential_store, candidate_slot, credential_work,
            credential_workspace, credential_workspace_capacity);
    CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
    if (stored != TlsIdentityCredentialStatus::Ok) {
        return TlsIdentityRuntimeStatus::StorageFailure;
    }
    const TlsIdentityRuntimeStatus committed = commitRecord(
        rotation_store, record, working->next, rotation_workspace,
        rotation_workspace_capacity, working->recovery);
    return committed;
}

TlsIdentityRuntimeStatus beginTlsIdentityRuntimeProbe(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityRotationRecord &record,
    uint64_t trusted_epoch_ms,
    uint64_t probe_deadline_epoch_ms,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    TlsIdentityRuntimeWorkingSet *working = runtimeWorking(
        workspace, workspace_capacity);
    if (working == nullptr) return TlsIdentityRuntimeStatus::InvalidArgument;
    RuntimeWorkingGuard guard(*working);
    if (beginTlsIdentityProbe(
            record, trusted_epoch_ms, probe_deadline_epoch_ms,
            working->next) !=
        TlsIdentityRotationStatus::Advanced) {
        return TlsIdentityRuntimeStatus::InvalidState;
    }
    const TlsIdentityRuntimeStatus status = commitRecord(
        rotation_store, record, working->next, workspace, workspace_capacity,
        working->recovery);
    return status;
}

TlsIdentityRuntimeStatus authenticateTlsIdentityRuntimeProbe(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityRotationRecord &record,
    const uint8_t observed_leaf_sha256[32],
    uint8_t *workspace,
    size_t workspace_capacity
) {
    TlsIdentityRuntimeWorkingSet *working = runtimeWorking(
        workspace, workspace_capacity);
    if (working == nullptr) return TlsIdentityRuntimeStatus::InvalidArgument;
    RuntimeWorkingGuard guard(*working);
    if (markTlsIdentityAuthenticated(
            record, observed_leaf_sha256, working->next) !=
        TlsIdentityRotationStatus::Advanced) {
        return TlsIdentityRuntimeStatus::AuthenticationFailure;
    }
    const TlsIdentityRuntimeStatus status = commitRecord(
        rotation_store, record, working->next, workspace, workspace_capacity,
        working->recovery);
    return status;
}

TlsIdentityRuntimeStatus activateTlsIdentityRuntime(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityActiveStateStore &active_store,
    TlsIdentityRotationRecord &record,
    uint64_t trusted_epoch_ms,
    uint64_t grace_deadline_epoch_ms,
    uint8_t *rotation_workspace,
    size_t rotation_workspace_capacity,
    TlsIdentityCredential &credential_work,
    uint8_t *credential_workspace,
    size_t credential_workspace_capacity
) {
    TlsIdentityRuntimeWorkingSet *working = runtimeWorking(
        rotation_workspace, rotation_workspace_capacity);
    if (working == nullptr) return TlsIdentityRuntimeStatus::InvalidArgument;
    RuntimeWorkingGuard guard(*working);
    if (record.phase == TlsIdentityRotationPhase::NewAuthenticated &&
        record.grace_deadline_epoch_ms == 0) {
        if (prepareTlsIdentityGrace(
                record, trusted_epoch_ms, grace_deadline_epoch_ms,
                working->next) != TlsIdentityRotationStatus::Advanced ||
            commitRecord(rotation_store, record, working->next,
                         rotation_workspace,
                         rotation_workspace_capacity, working->recovery) !=
                TlsIdentityRuntimeStatus::Advanced) {
            return TlsIdentityRuntimeStatus::StorageFailure;
        }
    } else if (record.phase != TlsIdentityRotationPhase::NewAuthenticated ||
               record.grace_deadline_epoch_ms != grace_deadline_epoch_ms) {
        return TlsIdentityRuntimeStatus::InvalidState;
    }
    CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
    if (loadTlsIdentityCredential(
            credential_store,
            static_cast<uint8_t>(record.prepared.generation & 1U),
            record.prepared, credential_work, credential_workspace,
            credential_workspace_capacity) !=
        TlsIdentityCredentialStatus::Ok) {
        return TlsIdentityRuntimeStatus::CredentialRejected;
    }
    if (active_store.commitActiveTlsIdentity(record.active, credential_work) !=
        TlsIdentityActiveStateStatus::Ok) {
        CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
        return TlsIdentityRuntimeStatus::StorageFailure;
    }
    CryptoProvider::secureZero(&credential_work, sizeof(credential_work));
    if (recoverActivatedTlsIdentityGrace(record, working->next) !=
        TlsIdentityRotationStatus::Advanced) {
        return TlsIdentityRuntimeStatus::InvalidState;
    }
    const TlsIdentityRuntimeStatus status = commitRecord(
        rotation_store, record, working->next, rotation_workspace,
        rotation_workspace_capacity, working->recovery);
    return status;
}

TlsIdentityRuntimeStatus finalizeTlsIdentityRuntime(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityRotationRecord &record,
    uint64_t trusted_epoch_ms,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    TlsIdentityRuntimeWorkingSet *working = runtimeWorking(
        workspace, workspace_capacity);
    if (working == nullptr) return TlsIdentityRuntimeStatus::InvalidArgument;
    RuntimeWorkingGuard guard(*working);
    if (record.phase == TlsIdentityRotationPhase::Finalized) {
        const uint8_t inactive_slot = static_cast<uint8_t>(
            (record.active.generation & 1U) ^ 1U);
        return credential_store.eraseTlsIdentityCredentialSlot(inactive_slot) ==
                TlsIdentityCredentialStatus::Ok
            ? TlsIdentityRuntimeStatus::Advanced
            : TlsIdentityRuntimeStatus::CleanupPending;
    }
    const uint8_t retiring_slot = static_cast<uint8_t>(
        record.retiring.generation & 1U);
    if (finalizeTlsIdentityRotation(
            record, trusted_epoch_ms, working->next) !=
        TlsIdentityRotationStatus::Advanced) {
        return TlsIdentityRuntimeStatus::InvalidState;
    }
    const TlsIdentityRuntimeStatus committed = commitRecord(
        rotation_store, record, working->next, workspace, workspace_capacity,
        working->recovery);
    if (committed != TlsIdentityRuntimeStatus::Advanced) return committed;
    return credential_store.eraseTlsIdentityCredentialSlot(retiring_slot) ==
            TlsIdentityCredentialStatus::Ok
        ? TlsIdentityRuntimeStatus::Advanced
        : TlsIdentityRuntimeStatus::CleanupPending;
}

TlsIdentityRuntimeStatus abortUnprovenTlsIdentityRuntime(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityRotationRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    TlsIdentityRuntimeWorkingSet *working = runtimeWorking(
        workspace, workspace_capacity);
    if (working == nullptr) return TlsIdentityRuntimeStatus::InvalidArgument;
    RuntimeWorkingGuard guard(*working);
    const uint8_t candidate_slot = static_cast<uint8_t>(
        record.prepared.generation & 1U);
    if (abortUnprovenTlsIdentityRotation(record, working->next) !=
        TlsIdentityRotationStatus::Advanced) {
        return TlsIdentityRuntimeStatus::InvalidState;
    }
    const TlsIdentityRuntimeStatus committed = commitRecord(
        rotation_store, record, working->next, workspace, workspace_capacity,
        working->recovery);
    if (committed != TlsIdentityRuntimeStatus::Advanced) return committed;
    return credential_store.eraseTlsIdentityCredentialSlot(candidate_slot) ==
            TlsIdentityCredentialStatus::Ok
        ? TlsIdentityRuntimeStatus::Advanced
        : TlsIdentityRuntimeStatus::CleanupPending;
}

} // namespace production
} // namespace rangelink
