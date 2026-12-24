#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/lan_protocol.h"
#include "rangelink_production/lan_receipt_journal.h"
#include "rangelink_production/role1_migration_transport_service.h"

namespace rangelink {
namespace production {

class ProductionRole1CutoverParkingAdapter;

enum class Role1CutoverParkingIngressStatus : uint8_t {
    Staged = 0,
    AlreadyStaged,
    NotReady,
    Rejected,
    StorageFailure,
    ResourceLimit,
    Quarantined,
};

// Non-copyable proof that a recovered request was freshly reconstructed from
// both protected request slots and re-bound to the physically current
// Consumed transport campaign.  A stored boolean or caller-supplied binding
// cannot enter the boot recovery writer barrier.
class Role1CutoverParkingRecoveryPermit final {
public:
    ~Role1CutoverParkingRecoveryPermit();
    Role1CutoverParkingRecoveryPermit(
        const Role1CutoverParkingRecoveryPermit &) = delete;
    Role1CutoverParkingRecoveryPermit &operator=(
        const Role1CutoverParkingRecoveryPermit &) = delete;
    Role1CutoverParkingRecoveryPermit(
        Role1CutoverParkingRecoveryPermit &&) = delete;
    Role1CutoverParkingRecoveryPermit &operator=(
        Role1CutoverParkingRecoveryPermit &&) = delete;

    bool valid() const;
    const core::RequestId &campaignOperationId() const;

private:
    Role1CutoverParkingRecoveryPermit();
    void clear();

    bool valid_;
    ProductionRole1CutoverParkingAdapter *issuer_;
    uint64_t issuer_serial_;
    core::RequestId campaign_operation_id_;
    uint8_t request_image_sha256_[32];

    friend class ProductionRole1CutoverParkingAdapter;
};

// Composite boundary owned by the subsystem.  Live ingress and recovered
// boot are intentionally distinct authority families.
class Role1CutoverParkingWriterBarrier {
public:
    virtual ~Role1CutoverParkingWriterBarrier() {}
    virtual bool enterCutoverParkingBoundary(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &campaign_operation_id
    ) = 0;
    virtual bool recoverCutoverParkingBoundary(
        Role1CutoverParkingRecoveryPermit &permit
    ) = 0;
    virtual bool cutoverParkingBoundaryLatched() const = 0;
    virtual bool cutoverParkingRuntimeTornDown() const = 0;
};

// The LAN bridge calls this after either a legacy baseline application
// session or an independently admitted direct maintenance first record. The
// adapter reparses exact_frame; typed projections from the bridge are not
// accepted as durable evidence.
class Role1CutoverParkingAuthenticatedIngress {
public:
    virtual ~Role1CutoverParkingAuthenticatedIngress() {}
    virtual bool readyForAuthenticatedCutover() const = 0;
    virtual bool maintenanceAdmissionDownstreamAnchor(
        bool &present,
        uint8_t image_hash[32]
    ) const = 0;
    virtual bool maintenanceAdmissionCommitEvidence(
        const LanMaintenanceAdmission &admission,
        uint8_t image_hash[32]
    ) const = 0;
    virtual Role1CutoverParkingIngressStatus
    preflightAuthenticatedCutover(
        const LanEnvelope &exact_envelope,
        const uint8_t *exact_frame,
        size_t exact_frame_length,
        const Role1MigrationAuthenticatedSessionBinding &live_binding,
        Role1MaintenanceIngressPlane ingress_plane
    ) = 0;
    virtual Role1CutoverParkingIngressStatus acceptAuthenticatedCutover(
        const LanEnvelope &exact_envelope,
        const uint8_t *exact_frame,
        size_t exact_frame_length,
        const Role1MigrationAuthenticatedSessionBinding &live_binding,
        Role1MaintenanceIngressPlane ingress_plane
    ) = 0;
    // Called only after the complete framed result was written to TLS.  A
    // disconnect/partial write leaves the durable request in uncertain state.
    virtual void authenticatedCutoverResultWritten(
        const core::RequestId &campaign_operation_id
    ) = 0;
    // The protected request may already exist, but the complete framed ACK
    // was not observed by the bridge.  The only permitted action is teardown
    // and reboot into protected-request recovery; normal LAN never reopens.
    virtual void authenticatedCutoverResultUncertain(
        const core::RequestId &campaign_operation_id
    ) = 0;
};

} // namespace production
} // namespace rangelink
