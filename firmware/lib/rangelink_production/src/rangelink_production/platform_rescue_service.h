#pragma once

#include <stdint.h>

#if defined(ARDUINO_ARCH_ESP32) && RANGELINK_OTA_IMAGE_ROLE == 2

#include "rangelink_production/platform_migration.h"
#include "rangelink_production/platform_rescue_transport.h"

namespace rangelink {
namespace production {

// Sole role-2 maintenance runtime owner.  It copies the narrow TLS identity
// and OTA verification policy before setup clears PersistentState, consumes
// the pre-TLS authority admission before publishing a listener, and retains
// exactly one move-only scratch lease until terminal cleanup/restart.
class ProductionRescueMaintenanceService final
    : public RescueMaintenanceServiceStartSink,
      public RescueTransportAuthenticatedInstallContinuation,
      public EspRescueOtaRuntimeIdentityProvider,
      public RescueAuthenticatedRuntimeObservationSink {
public:
    ProductionRescueMaintenanceService();
    ~ProductionRescueMaintenanceService() override;
    ProductionRescueMaintenanceService(
        const ProductionRescueMaintenanceService &) = delete;
    ProductionRescueMaintenanceService &operator=(
        const ProductionRescueMaintenanceService &) = delete;
    ProductionRescueMaintenanceService(
        ProductionRescueMaintenanceService &&) = delete;
    ProductionRescueMaintenanceService &operator=(
        ProductionRescueMaintenanceService &&) = delete;

    // Copies only the board TLS identity and OTA public-key material needed
    // by role-2 before setup scrubs the decoded PersistentState. Wi-Fi owns a
    // separate fixed-buffer snapshot; no pointer into provisioning survives.
    bool prepareIdentity(const PersistentProvisioning &provisioning);

    bool consumeAdmissionAndStart(
        RescueOtaSessionAdmission &admission,
        const RescueOtaSessionBinding &binding,
        const RescueOtaRuntimeObservation &runtime_observation,
        const PersistentProvisioning &provisioning,
        AtomicPersistentStore::ScratchLease &&scratch_lease,
        RescueMaintenanceAuthorityContinuation &authority_continuation,
        uint64_t now_ms
    ) override;

    bool readyForAuthenticatedInstall() const override;
    RescueOtaSessionStatus beginVerifiedInstall(
        ProductionRescueOtaCoordinator &coordinator,
        uint64_t client_id,
        RescueOtaManifestAuthorization &authorization,
        const RescueTransportAuthenticatedInstallContext &transport_context,
        uint64_t now_ms
    ) override;
    bool releaseCompletedInstall() override;
    void abortAndRelease() override;

    bool readRuntimeIdentity(
        RescueOtaRuntimeObservation &output
    ) override;
    bool replaceForAuthenticatedInstall(
        const RescueOtaRuntimeObservation &observation
    ) override;

    RescueTransportStatus poll(uint64_t now_ms);
    void shutdown();
    bool active() const;

private:
    struct Impl;
    Impl *impl_;
};

} // namespace production
} // namespace rangelink

#endif
