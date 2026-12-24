#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/ota_image_descriptor.h"
#include "rangelink_production/ota_installer_contract.h"
#include "rangelink_production/ota_transaction_contract.h"

namespace rangelink {
namespace production {

class TrustedRole1MigrationPlanCoordinator;
class ProductionRole1MigrationPlanOwner;

// Role-1 may install exactly one signed role-2 rescue image into the inactive
// canonical OTA partition.  This status deliberately has no boot-selection or
// restart success: those side effects remain owned by C2a reconciliation.
enum class PlatformRole1RescueInstallerStatus : uint8_t {
    Ok = 0,
    Completed,
    Idle,
    InvalidArgument,
    InvalidState,
    PolicyRejected,
    ManifestRejected,
    TransactionRejected,
    FlashFailure,
    ExtraBytes,
    ShortImage,
    DigestMismatch,
    DescriptorMismatch,
    ReadbackFailure,
    ResourceLimit,
};

// Identity-zeroed classification of the inactive target immediately after
// the explicit otadata invalidation step.  These values never authorize
// readback, ImageVerified, selection or boot; the allowed set only permits a
// complete offset-zero overwrite under the still-live phase-12 permit.
enum class Role1RescuePreWriteTargetState : uint8_t {
    NotFound = 0,
    Undefined,
    Valid,
    Invalid,
    Aborted,
    New,
    PendingVerify,
    Unknown,
    IoFailure,
};

bool role1RescuePreWriteTargetIsDisposable(
    Role1RescuePreWriteTargetState state
);

struct Role1RescueFullReadbackEvidence {
    OtaPartitionIdentity partition;
    uint32_t image_length;
    uint8_t image_sha256[32];
    OtaImageDescriptor descriptor;
    size_t valid_descriptor_count;
};

// The platform seam intentionally has no set-boot, restart, mark-valid,
// network, lifecycle, authority, or journal primitive.  fullReadback() is
// independent of a live flash handle so a reboot can re-establish the exact
// signed-image evidence without rewriting flash.
class Role1RescueInstallerPlatformOps {
public:
    virtual ~Role1RescueInstallerPlatformOps() {}
    // Production reserves the INTERNAL object and readback workspace for the
    // process lifetime. The plan-specific SDK handle is reserved separately,
    // after the exact signed target is known and before durable phase 12.
    virtual bool resourcesReady() const { return true; }
    virtual bool observeRunningPartition(
        OtaPartitionIdentity &output
    ) = 0;
    // Plan-specific, allocation-only SDK reservation. It is called after the
    // signed target snapshot but before phase 12 is committed and must not
    // erase app bytes or mutate OTA metadata. On false it must release any SDK
    // handle/hash and restore source/target reservation state to empty.
    virtual bool reserveFlash(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length
    ) = 0;
    // This binds the already-reserved, side-effect-free SDK handle to the exact
    // signed target. It must not erase app flash or mutate OTA metadata.
    virtual bool beginFlash(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length
    ) = 0;
    // Called only after the durable write-ahead boundary. It invalidates the
    // inactive target's boot metadata and freshly proves that the exact source
    // remains VALID, running, and selected before writeFlash() can mutate byte
    // zero. A failed arm consumes the volatile reservation and requires reboot.
    virtual bool armFlashMutation(
        const OtaPartitionIdentity &source
    ) = 0;
    virtual bool writeFlash(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) = 0;
    virtual bool finishFlash(uint8_t streaming_sha256[32]) = 0;
    virtual void abortFlash() = 0;
    virtual bool fullReadback(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length,
        Role1RescueFullReadbackEvidence &output
    ) = 0;
    // fullReadback never consumes an unused reservation. The installer keeps
    // it across IO/digest/descriptor misses for same-boot offset-zero rewrite,
    // and explicitly aborts/releases it only after exact readback or a fault.
};

// Complete immutable inputs used to derive the RescueValidation transaction.
// The trusted coordinator constructs source from the loaded migration root;
// callers never supply a generic "source is trusted" boolean.
struct Role1RescueInstallPlan {
    OtaManifestV2 signed_manifest;
    OtaV2VerificationContext verification_context;
    OtaImageContract compatibility_source;
    uint32_t source_minimum_secure_version;
    uint64_t persistent_state_generation;
    uint64_t persistent_state_installed_software_version;
    uint8_t persistent_state_digest[32];
};

// One-shot result of signature verification plus complete flash readback.  It
// can be consumed only by the trusted Role-1 coordinator to publish the exact
// RescueValidation/ImageVerified journal transaction.
class VerifiedRole1RescueInstall final {
public:
    VerifiedRole1RescueInstall();
    ~VerifiedRole1RescueInstall();
    VerifiedRole1RescueInstall(
        const VerifiedRole1RescueInstall &) = delete;
    VerifiedRole1RescueInstall &operator=(
        const VerifiedRole1RescueInstall &) = delete;
    VerifiedRole1RescueInstall(
        VerifiedRole1RescueInstall &&) = delete;
    VerifiedRole1RescueInstall &operator=(
        VerifiedRole1RescueInstall &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class ProductionRole1RescueInstaller *issuer_;
    uint64_t issuer_serial_;
    uint8_t transaction_digest_[32];

    friend class ProductionRole1RescueInstaller;
    friend class TrustedRole1MigrationPlanCoordinator;
    friend class ProductionRole1MigrationPlanOwner;
};

class ProductionRole1RescueInstaller final {
public:
    explicit ProductionRole1RescueInstaller(
        Role1RescueInstallerPlatformOps &platform
    );
    ~ProductionRole1RescueInstaller();
    ProductionRole1RescueInstaller(
        const ProductionRole1RescueInstaller &) = delete;
    ProductionRole1RescueInstaller &operator=(
        const ProductionRole1RescueInstaller &) = delete;
    ProductionRole1RescueInstaller(
        ProductionRole1RescueInstaller &&) = delete;
    ProductionRole1RescueInstaller &operator=(
        ProductionRole1RescueInstaller &&) = delete;

    // Authenticates and snapshots the signed plan before the durable write
    // intent is created.  This does not bind, arm, erase, or write the target.
    PlatformRole1RescueInstallerStatus prepare(
        const Role1RescueInstallPlan &plan
    );
    // Reachable only after the trusted coordinator has retained the exact
    // phase-12 permit in this object.  It binds the pre-reserved SDK handle and
    // performs the first target mutation (metadata invalidation) in one order.
    PlatformRole1RescueInstallerStatus beginPreparedFlash();
    PlatformRole1RescueInstallerStatus write(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    );
    PlatformRole1RescueInstallerStatus finishAndReadback(
        VerifiedRole1RescueInstall &output
    );

    // Same-boot-only optimization: the exact target may be independently
    // re-read before any mutation. Reboot retry permits never call this path;
    // they always invalidate and rewrite the full image from offset zero.
    PlatformRole1RescueInstallerStatus recoverPreparedFromFullReadback(
        VerifiedRole1RescueInstall &output
    );

    void abort();
    bool active() const;
    bool resourcesReady() const;
    bool targetWriteIntentReady() const;
    bool requiresOffsetZeroRewrite() const;
    bool recoveryRestartRequired() const;
    PlatformRole1RescueInstallerStatus status() const;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    // Host-only seam for isolated installer/runtime tests. Production builds
    // have no admission method and can bind only a journal-minted permit.
    bool bindTargetWriteIntentForTesting(bool reboot_retry = false);
#endif

private:
    PlatformRole1RescueInstallerStatus snapshotPlan(
        const Role1RescueInstallPlan &plan
    );
    PlatformRole1RescueInstallerStatus readAndValidateFullReadback(
        const uint8_t *streaming_digest,
        Role1RescueFullReadbackEvidence &readback
    );
    PlatformRole1RescueInstallerStatus sealEvidence(
        VerifiedRole1RescueInstall &output
    );
    bool bindTargetWriteIntent(
        AtomicOtaJournalStore &journal,
        OtaJournalBlobStore &store,
        OtaJournalRecord &record,
        bool reboot_retry
    );
    bool targetWriteIntentExact() const;
    PlatformRole1RescueInstallerStatus completeTargetWriteIntent(
        const Role1RescueFullReadbackEvidence &readback
    );
    void requireRecoveryRestart(bool abort_flash);
    void completeJournalConsumption(
        VerifiedRole1RescueInstall &evidence,
        bool success
    );
    void reset(bool abort_flash);
    PlatformRole1RescueInstallerStatus fail(
        PlatformRole1RescueInstallerStatus status,
        bool abort_flash
    );

    Role1RescueInstallerPlatformOps &platform_;
    Role1RescueInstallPlan plan_;
    OtaTransactionContractInput transaction_input_;
    VerifiedOtaTransaction pending_transaction_;
    OtaTargetWriteIntentPermit target_write_permit_;
    AtomicOtaJournalStore *intent_journal_;
    OtaJournalBlobStore *intent_store_;
    OtaJournalRecord *intent_record_;
    OtaInstallerContractGate gate_;
    uint64_t evidence_serial_;
    uint64_t outstanding_evidence_serial_;
    uint32_t streamed_length_;
    PlatformRole1RescueInstallerStatus status_;
    bool flash_active_;
    bool flash_reserved_;
    bool plan_ready_;
    bool intent_bound_;
    bool reboot_retry_;
    bool recovery_restart_required_;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    bool test_target_write_intent_;
#endif

    friend class TrustedRole1MigrationPlanCoordinator;
};

#if defined(ARDUINO_ARCH_ESP32)
// ESP-IDF implementation of the narrow role-1 mutation seam.  The adapter
// rejects the running partition, owns the OTA handle on one FreeRTOS task, and
// independently verifies the complete ESP image and unique RangeLink image
// descriptor during readback.
class EspRole1RescueInstallerPlatformOps final
    : public Role1RescueInstallerPlatformOps {
public:
    EspRole1RescueInstallerPlatformOps();
    ~EspRole1RescueInstallerPlatformOps() override;
    EspRole1RescueInstallerPlatformOps(
        const EspRole1RescueInstallerPlatformOps &) = delete;
    EspRole1RescueInstallerPlatformOps &operator=(
        const EspRole1RescueInstallerPlatformOps &) = delete;
    EspRole1RescueInstallerPlatformOps(
        EspRole1RescueInstallerPlatformOps &&) = delete;
    EspRole1RescueInstallerPlatformOps &operator=(
        EspRole1RescueInstallerPlatformOps &&) = delete;

    bool resourcesReady() const override;
    bool observeRunningPartition(
        OtaPartitionIdentity &output
    ) override;
    bool reserveFlash(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length
    ) override;
    bool beginFlash(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length
    ) override;
    bool armFlashMutation(
        const OtaPartitionIdentity &source
    ) override;
    bool writeFlash(
        uint32_t offset,
        const uint8_t *bytes,
        size_t length
    ) override;
    bool finishFlash(uint8_t streaming_sha256[32]) override;
    void abortFlash() override;
    bool fullReadback(
        const OtaPartitionIdentity &target,
        uint32_t exact_image_length,
        Role1RescueFullReadbackEvidence &output
    ) override;

private:
    struct Impl;
    Impl *impl_;
};
#endif

} // namespace production
} // namespace rangelink

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
namespace rangelink {
namespace production {

bool role1RescueInvalidateOutcomeAcceptedForTesting(
    int32_t result,
    int32_t success_result,
    int32_t already_invalid_result,
    bool source_still_exact,
    bool target_not_selectable
);

} // namespace production
} // namespace rangelink
#endif
