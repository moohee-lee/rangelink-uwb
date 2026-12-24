#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/tls_identity_package.h"

namespace rangelink {
namespace production {

enum class TlsIdentityActiveStateStatus : uint8_t {
    Ok = 0,
    InvalidState,
    StorageFailure,
};

class TlsIdentityActiveStateStore {
public:
    virtual ~TlsIdentityActiveStateStore() {}
    virtual TlsIdentityActiveStateStatus loadActiveTlsIdentity(
        TlsIdentityDescriptor &output) = 0;
    virtual TlsIdentityActiveStateStatus commitActiveTlsIdentity(
        const TlsIdentityDescriptor &expected,
        const TlsIdentityCredential &candidate) = 0;
};

class TlsIdentityMaterialVerifier {
public:
    virtual ~TlsIdentityMaterialVerifier() {}
    virtual bool verifyTlsIdentityMaterial(
        const TlsIdentityCredential &credential) = 0;
};

enum class TlsIdentityRuntimeStatus : uint8_t {
    Ready = 0,
    Initialized,
    Advanced,
    ActivationResumeRequired,
    CleanupPending,
    InvalidArgument,
    InvalidState,
    AuthenticationFailure,
    CredentialRejected,
    StorageFailure,
    AuthorityMismatch,
    Quarantined,
};

struct TlsIdentityRuntimeResult {
    TlsIdentityRuntimeStatus status;
    TlsIdentityRotationRecord record;
};

// Journal codec bytes plus all sensitive recovery/transition records used by
// one runtime operation. Production supplies this from INTERNAL DRAM (the
// boot arena or the LAN actor's single-owner arena), never from task stack or
// external PSRAM.
constexpr size_t kTlsIdentityRuntimeWorkspaceBytes = 4096;

TlsIdentityRuntimeResult reconcileTlsIdentityRuntime(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityActiveStateStore &active_store,
    uint8_t *rotation_workspace,
    size_t rotation_workspace_capacity,
    TlsIdentityCredential &credential_work,
    uint8_t *credential_workspace,
    size_t credential_workspace_capacity);
TlsIdentityRuntimeStatus reconcileTlsIdentityRuntimeInto(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityActiveStateStore &active_store,
    uint8_t *rotation_workspace,
    size_t rotation_workspace_capacity,
    TlsIdentityCredential &credential_work,
    uint8_t *credential_workspace,
    size_t credential_workspace_capacity,
    TlsIdentityRuntimeResult &output);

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
    size_t credential_workspace_capacity);

TlsIdentityRuntimeStatus beginTlsIdentityRuntimeProbe(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityRotationRecord &record,
    uint64_t trusted_epoch_ms,
    uint64_t probe_deadline_epoch_ms,
    uint8_t *workspace,
    size_t workspace_capacity);

TlsIdentityRuntimeStatus authenticateTlsIdentityRuntimeProbe(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityRotationRecord &record,
    const uint8_t observed_leaf_sha256[32],
    uint8_t *workspace,
    size_t workspace_capacity);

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
    size_t credential_workspace_capacity);

TlsIdentityRuntimeStatus finalizeTlsIdentityRuntime(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityRotationRecord &record,
    uint64_t trusted_epoch_ms,
    uint8_t *workspace,
    size_t workspace_capacity);

TlsIdentityRuntimeStatus abortUnprovenTlsIdentityRuntime(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityRotationRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity);

} // namespace production
} // namespace rangelink
