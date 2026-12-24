#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_authority.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/ota_journal.h"
#include "rangelink_production/ota_reconciliation.h"
#include "rangelink_production/ota_transaction_contract.h"
#include "rangelink_production/role1_migration_runtime.h"
#include "rangelink_production/state_capsule_v5.h"

namespace rangelink {
namespace production {

enum class Role1NormalWriterDisposition : uint8_t {
    ReopenAllowed = 0,
    KeepFrozen,
};

// Implemented by the live authenticated controller owner.  The transport must
// durably reserve its inbound replay operation and every Ready/terminal
// transmit sequence before beginAuthenticatedFreeze() succeeds.  From that
// point until endAuthenticatedFreeze(), no normal v4 writer may commit.  A
// later, separate reboot-reconciliation owner may perform only the typed
// one-shot migration transport-floor merge and RescueVerified capsule/root
// catch-up before it marks its own A/B journal consumed and releases normal
// compatibility service; this continuation never performs that release.
class Role1MigrationContinuationPlatformOps {
public:
    virtual ~Role1MigrationContinuationPlatformOps() {}
    virtual bool beginAuthenticatedFreeze(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) = 0;
    virtual bool revalidateFrozenAuthority(
        const core::RequestId &operation_id
    ) = 0;
    virtual bool observeFrozenCompatibility(
        PersistentState &state,
        AtomicPersistentStore &legacy_store,
        StateBlobStore &legacy_blobs,
        AtomicPersistentStore::ScratchLease &scratch_lease,
        const OtaJournalRecord &journal,
        OtaBootObservation &observation,
        OtaImageContract &running_image
    ) = 0;
    virtual void endAuthenticatedFreeze(
        const core::RequestId &operation_id,
        Role1NormalWriterDisposition disposition
    ) = 0;
};

// Transport-neutral, single-attempt owner.  It retains the sole v4 scratch
// lease across artifact delivery and exposes neither stores, raw roots nor
// mutation permits.  Every durable transition is followed by an exact reload.
class ProductionRole1MigrationLocalContinuation final
    : public Role1MigrationLocalContinuation {
public:
    ProductionRole1MigrationLocalContinuation(
        Role1MigrationContinuationPlatformOps &platform,
        AtomicPersistentStore &legacy_store,
        StateBlobStore &legacy_blobs,
        AtomicMigrationLifecycleLatch &lifecycle,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        AtomicV5CapsuleStore &capsules,
        V5CapsuleBlobStore &capsule_blobs,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        AtomicRole1CompatibilityCheckpointStore &checkpoint,
        Role1CompatibilityCheckpointBlobStore &checkpoint_blobs
    );
    ~ProductionRole1MigrationLocalContinuation() override;
    ProductionRole1MigrationLocalContinuation(
        const ProductionRole1MigrationLocalContinuation &) = delete;
    ProductionRole1MigrationLocalContinuation &operator=(
        const ProductionRole1MigrationLocalContinuation &) = delete;

    Role1MigrationContinuationStatus deriveSignedRescueInstallPlan(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id,
        const OtaManifestV2 &signed_manifest,
        Role1RescueInstallPlan &output
    ) override;
    Role1MigrationContinuationStatus prepareRescueInstallPublication(
        const core::RequestId &operation_id,
        ProductionRole1MigrationPlanOwner &owner
    ) override;
    Role1MigrationContinuationStatus publishVerifiedRescueInstall(
        const core::RequestId &operation_id,
        ProductionRole1MigrationPlanOwner &owner
    ) override;
    void abortRole1Migration(
        const core::RequestId &operation_id
    ) override;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_MIGRATION_CONTINUATION_STANDALONE)
    bool scratchLeaseHeldForTesting() const;
    bool irreversibleForTesting() const;
#endif

private:
    bool operationMatches(const core::RequestId &operation_id) const;
    Role1MigrationContinuationStatus loadFreshLegacyRoot(
        V5LegacySourceIdentity &source,
        size_t &encoded_length
    );
    Role1MigrationContinuationStatus reloadAuthority();
    Role1MigrationContinuationStatus loadAndRepairLifecycle();
    Role1MigrationContinuationStatus synchronizeShadow(
        const V5LegacySourceIdentity &fresh_source,
        size_t legacy_length
    );
    Role1MigrationContinuationStatus reloadFrozenRootExact();
    Role1MigrationContinuationStatus verifyCompletedMigrationState();
    Role1MigrationContinuationStatus loadReferencedCapsuleEvidence(
        V5LoadedCapsuleEvidence &evidence
    );
    Role1MigrationContinuationStatus runOwnerPublication(
        ProductionRole1MigrationPlanOwner &owner,
        bool installed_rescue_required
    );
    Role1MigrationContinuationStatus buildPlan(
        const OtaManifestV2 &signed_manifest,
        const OtaImageContract &running_image,
        const OtaBootObservation &observation,
        Role1RescueInstallPlan &output
    );
    void finishAttempt(Role1NormalWriterDisposition disposition);

    Role1MigrationContinuationPlatformOps &platform_;
    AtomicPersistentStore &legacy_store_;
    StateBlobStore &legacy_blobs_;
    AtomicMigrationLifecycleLatch &lifecycle_;
    MigrationLifecycleBlobStore &lifecycle_blobs_;
    AtomicMigrationAuthorityStore &authority_;
    MigrationAuthorityBlobStore &authority_blobs_;
    MigrationAuthorityCommitJournal &authority_journal_;
    AtomicV5CapsuleStore &capsules_;
    V5CapsuleBlobStore &capsule_blobs_;
    AtomicOtaJournalStore &ota_journal_;
    OtaJournalBlobStore &ota_blobs_;
    AtomicRole1CompatibilityCheckpointStore &checkpoint_;
    Role1CompatibilityCheckpointBlobStore &checkpoint_blobs_;
    AtomicPersistentStore::ScratchLease scratch_lease_;
    PersistentState state_;
    V5LegacySourceIdentity frozen_source_;
    MigrationAuthorityRecord authority_record_;
    MigrationAuthorityMetadata authority_metadata_;
    V5CapsuleMetadata capsule_metadata_;
    OtaJournalRecord ota_record_;
    core::RequestId operation_id_;
    // Call-scoped publication working set. This continuation already owns one
    // call at a time - `state_`, `authority_record_` and `ota_record_` are the
    // same single-owner records - and the scoped guard in the implementation
    // scrubs these on entry and on every exit path. They were locals until the
    // production stack budget measured runOwnerPublication() at a 2,048-byte
    // reachable frame and synchronizeShadow() at 1,296 bytes.
    OtaBootObservation publication_observation_;
    OtaImageContract publication_running_image_;
    OtaTerminalReceipt publication_receipt_;
    MigrationAuthorityRecord shadow_next_;
    void scrubPublicationWorkingSet();

    class ScopedPublicationWorkingSet final {
    public:
        explicit ScopedPublicationWorkingSet(
            ProductionRole1MigrationLocalContinuation &owner
        ) : owner_(owner) {
            owner_.scrubPublicationWorkingSet();
        }
        ~ScopedPublicationWorkingSet() {
            owner_.scrubPublicationWorkingSet();
        }
        ScopedPublicationWorkingSet(
            const ScopedPublicationWorkingSet &) = delete;
        ScopedPublicationWorkingSet &operator=(
            const ScopedPublicationWorkingSet &) = delete;

    private:
        ProductionRole1MigrationLocalContinuation &owner_;
    };

    uint64_t observation_sequence_;
    bool active_;
    bool prepared_;
    bool irreversible_;
    bool terminal_;
};

#if defined(ARDUINO_ARCH_ESP32)

// Narrow callback to the eventual LAN/controller integration.  It exposes no
// TLS key, controller proof key, store or permit; the controller performs the
// live binding comparison and owns quiescing/reopening every normal v4 writer.
class EspRole1MigrationLiveController {
public:
    virtual ~EspRole1MigrationLiveController() {}
    virtual bool revalidateAndFreeze(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) = 0;
    virtual bool revalidateFrozen(
        const core::RequestId &operation_id
    ) = 0;
    // A network/session boolean is not a device-health attestation.  The
    // controller must obtain a fresh local health result for the exact frozen
    // operation before C2a may mint a terminal receipt.
    virtual bool observeFrozenLocalHealth(
        const core::RequestId &operation_id,
        OtaLocalHealth &health
    ) = 0;
    virtual void releaseFrozen(
        const core::RequestId &operation_id,
        Role1NormalWriterDisposition disposition
    ) = 0;
};

class EspRole1MigrationContinuationPlatformOps final
    : public Role1MigrationContinuationPlatformOps {
public:
    explicit EspRole1MigrationContinuationPlatformOps(
        EspRole1MigrationLiveController &controller
    );
    bool beginAuthenticatedFreeze(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) override;
    bool revalidateFrozenAuthority(
        const core::RequestId &operation_id
    ) override;
    bool observeFrozenCompatibility(
        PersistentState &state,
        AtomicPersistentStore &legacy_store,
        StateBlobStore &legacy_blobs,
        AtomicPersistentStore::ScratchLease &scratch_lease,
        const OtaJournalRecord &journal,
        OtaBootObservation &observation,
        OtaImageContract &running_image
    ) override;
    void endAuthenticatedFreeze(
        const core::RequestId &operation_id,
        Role1NormalWriterDisposition disposition
    ) override;

private:
    EspRole1MigrationLiveController &controller_;
    uint64_t boot_session_nonce_;
    core::RequestId active_operation_id_;
    bool active_;
};

#endif

} // namespace production
} // namespace rangelink
