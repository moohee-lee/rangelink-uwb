#include "test_support.h"

#include <cstdio>
#include <initializer_list>
#include <string.h>

#include "rangelink_production/ota_reconciliation.h"

using namespace rangelink::production;

namespace {

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 19U);
    }
}

OtaImageCapabilityBinding imageCapability(
    OtaImageRole role,
    uint32_t image_size
) {
    OtaImageCapabilityBinding capability = {};
    memcpy(capability.product_id, kRangeLinkOtaProductId,
           sizeof(capability.product_id));
    capability.role = role;
    capability.reader_abi = kRangeLinkOtaReaderAbi;
    capability.writer_schema = role == OtaImageRole::V5Operational
        ? kOtaV5StateSchemaVersion : kPersistentSchemaVersionV4;
    capability.readable_schema_mask = role == OtaImageRole::V5Operational
        ? otaReadableSchemaBit(kPersistentSchemaVersionV4) |
            otaReadableSchemaBit(kOtaV5StateSchemaVersion)
        : role == OtaImageRole::V5RescueMigrator
            ? otaReadableSchemaBit(kPersistentSchemaVersionV3) |
                otaReadableSchemaBit(kPersistentSchemaVersionV4) |
                otaReadableSchemaBit(kOtaV5StateSchemaVersion)
            : otaReadableSchemaBit(kPersistentSchemaVersionV3) |
                otaReadableSchemaBit(kPersistentSchemaVersionV4);
    capability.journal_abi = kRangeLinkOtaJournalAbi;
    capability.authority_abi = kRangeLinkMigrationAuthorityAbi;
    capability.verified_image_length = image_size;
    return capability;
}

OtaJournalRecord journalRecord(
    OtaJournalPhase phase,
    OtaTransactionKind kind = OtaTransactionKind::OperationalUpdate
) {
    OtaJournalRecord record = {};
    if (phase == OtaJournalPhase::None) {
        initializeOtaJournalNone(record);
        return record;
    }
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = static_cast<uint64_t>(phase) + 1U;
    record.phase = phase;
    OtaJournalTransaction &transaction = record.transaction;
    transaction.kind = kind;
    fillBytes(transaction.transaction_digest,
              sizeof(transaction.transaction_digest), 0x10U);
    fillBytes(transaction.board_id, sizeof(transaction.board_id), 0x20U);
    transaction.source_partition = {
        OtaImageSlot::Ota0, UINT32_C(0x030000), UINT32_C(0x400000),
    };
    transaction.target_partition = {
        OtaImageSlot::Ota1, UINT32_C(0x430000), UINT32_C(0x400000),
    };
    transaction.source_image_size = UINT32_C(0x101000);
    transaction.target_image_size = UINT32_C(0x121000);
    transaction.source_software_version = 10;
    transaction.target_software_version = 11;
    transaction.source_secure_version = 4;
    transaction.source_minimum_secure_version = 3;
    transaction.target_secure_version = 4;
    fillBytes(transaction.source_image_digest,
              sizeof(transaction.source_image_digest), 0x40U);
    fillBytes(transaction.target_image_digest,
              sizeof(transaction.target_image_digest), 0x50U);
    OtaImageRole source_role = OtaImageRole::V5Operational;
    OtaImageRole target_role = OtaImageRole::V5Operational;
    if (kind == OtaTransactionKind::CompatibilityUpdate) {
        source_role = OtaImageRole::CompatibilityOperational;
        target_role = OtaImageRole::CompatibilityOperational;
    } else if (kind == OtaTransactionKind::RescueValidation ||
               kind ==
                   OtaTransactionKind::EnterParkedRescueForMaintenance) {
        source_role = OtaImageRole::CompatibilityOperational;
        target_role = OtaImageRole::V5RescueMigrator;
    } else if (kind == OtaTransactionKind::RescueToOperational) {
        source_role = OtaImageRole::V5RescueMigrator;
        target_role = OtaImageRole::V5Operational;
    }
    transaction.source_capability = imageCapability(
        source_role, transaction.source_image_size);
    transaction.target_capability = imageCapability(
        target_role, transaction.target_image_size);
    transaction.persistent_state_generation = 17;
    transaction.persistent_state_installed_software_version =
        kind == OtaTransactionKind::RescueToOperational
            ? transaction.source_software_version - 1U
            : transaction.source_software_version;
    fillBytes(transaction.persistent_state_digest,
              sizeof(transaction.persistent_state_digest), 0x60U);
    fillBytes(transaction.target_persistent_state_digest,
              sizeof(transaction.target_persistent_state_digest), 0x70U);
    if (kind == OtaTransactionKind::RescueValidation ||
        kind == OtaTransactionKind::EnterParkedRescueForMaintenance ||
        kind == OtaTransactionKind::RescueToOperational) {
        memcpy(transaction.target_persistent_state_digest,
               transaction.persistent_state_digest,
               sizeof(transaction.target_persistent_state_digest));
    }
    if (kind == OtaTransactionKind::EnterParkedRescueForMaintenance) {
        transaction.predecessor_receipt.journal_generation = 7;
        transaction.predecessor_receipt.phase =
            OtaJournalPhase::RescueParked;
        transaction.predecessor_receipt.transaction_kind =
            OtaTransactionKind::RescueValidation;
        fillBytes(transaction.predecessor_receipt.transaction_digest,
                  sizeof(transaction.predecessor_receipt.transaction_digest),
                  0x80U);
    } else if (kind == OtaTransactionKind::RescueToOperational) {
        transaction.predecessor_receipt.journal_generation = 8;
        transaction.predecessor_receipt.phase =
            OtaJournalPhase::RescueMaintenance;
        transaction.predecessor_receipt.transaction_kind =
            OtaTransactionKind::EnterParkedRescueForMaintenance;
        fillBytes(transaction.predecessor_receipt.transaction_digest,
                  sizeof(transaction.predecessor_receipt.transaction_digest),
                  0x90U);
    }
    return record;
}

OtaObservedImage observedImage(
    const OtaPartitionIdentity &partition,
    uint32_t image_size,
    const uint8_t digest[32],
    uint64_t software_version,
    uint32_t secure_version,
    OtaPlatformImageState state,
    const OtaImageCapabilityBinding &capability
) {
    OtaObservedImage observed = {};
    observed.evidence_status = OtaImageEvidenceStatus::Verified;
    observed.partition = partition;
    observed.image_size = image_size;
    memcpy(observed.image_digest, digest, sizeof(observed.image_digest));
    observed.software_version = software_version;
    observed.secure_version = secure_version;
    observed.state = state;
    observed.capability = capability;
    return observed;
}

OtaBootObservation sourceObservation(
    const OtaJournalRecord &record,
    OtaPlatformImageState target_state = OtaPlatformImageState::Undefined
) {
    OtaBootObservation observation = {};
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.current_boot_session_nonce = UINT64_C(0xC2A00001);
    observation.canonical_ota0 = {
        OtaImageSlot::Ota0, UINT32_C(0x030000), UINT32_C(0x400000),
    };
    observation.canonical_ota1 = {
        OtaImageSlot::Ota1, UINT32_C(0x430000), UINT32_C(0x400000),
    };
    observation.running_partition = record.transaction.source_partition;
    observation.boot_partition = record.transaction.source_partition;
    observation.running_state = OtaPlatformImageState::Valid;
    observation.source = observedImage(
        record.transaction.source_partition,
        record.transaction.source_image_size,
        record.transaction.source_image_digest,
        record.transaction.source_software_version,
        record.transaction.source_secure_version,
        OtaPlatformImageState::Valid,
        record.transaction.source_capability);
    observation.running_image = observation.source;
    observation.target = observedImage(
        record.transaction.target_partition,
        record.transaction.target_image_size,
        record.transaction.target_image_digest,
        record.transaction.target_software_version,
        record.transaction.target_secure_version,
        target_state,
        record.transaction.target_capability);
    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.board_identity_provisioned = true;
    memcpy(observation.protected_state.board_id,
           record.transaction.board_id,
           sizeof(observation.protected_state.board_id));
    observation.protected_state.active_generation =
        record.transaction.persistent_state_generation;
    memcpy(observation.protected_state.active_digest,
           record.transaction.persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        record.transaction.persistent_state_installed_software_version;
    observation.protected_state.minimum_secure_version =
        record.transaction.source_minimum_secure_version;
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    observation.hardware_secure_floor =
        record.transaction.source_secure_version;
    observation.local_health = OtaLocalHealth::Pending;
    return observation;
}

void armSelectionLease(
    const OtaJournalRecord &record,
    OtaBootObservation &observation,
    OtaSelectionLeasePurpose purpose =
        OtaSelectionLeasePurpose::SelectTarget,
    uint64_t nonce = UINT64_C(0xC2A00001)
) {
    observation.current_boot_session_nonce = nonce;
    observation.selection_lease.status =
        OtaSelectionLeaseStatus::ArmedForCurrentBoot;
    observation.selection_lease.purpose = purpose;
    observation.selection_lease.boot_session_nonce = nonce;
    observation.selection_lease.journal_generation = record.generation;
    memcpy(observation.selection_lease.transaction_digest,
           record.transaction.transaction_digest,
           sizeof(observation.selection_lease.transaction_digest));
    observation.selection_lease.destination_partition =
        purpose == OtaSelectionLeasePurpose::ReturnToSource
            ? record.transaction.source_partition
            : record.transaction.target_partition;
}

void setTargetProtectedState(
    const OtaJournalRecord &record,
    OtaBootObservation &observation
) {
    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.active_generation =
        record.transaction.persistent_state_generation + 1U;
    memcpy(observation.protected_state.active_digest,
           record.transaction.target_persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        record.transaction.target_software_version;
    observation.protected_state.minimum_secure_version =
        record.transaction.target_secure_version;
    observation.protected_state.ota_pending_confirmation = false;
}

OtaBootObservation targetObservation(
    const OtaJournalRecord &record,
    OtaPlatformImageState state
) {
    OtaBootObservation observation = sourceObservation(record, state);
    observation.running_partition = record.transaction.target_partition;
    observation.boot_partition = record.transaction.target_partition;
    observation.running_state = state;
    observation.running_image = observation.target;
    return observation;
}

OtaPartitionIdentity otherPartition() {
    const OtaPartitionIdentity other = {
        OtaImageSlot::Ota0, UINT32_C(0x900000), UINT32_C(0x100000),
    };
    return other;
}

enum class Role : uint8_t {
    Source = 0,
    Target = 1,
    Other = 2,
};

enum class RootRelation : uint8_t {
    Source = 0,
    Target,
    Mismatch,
    Failure,
};

void setRootRelation(
    RootRelation relation,
    const OtaJournalRecord &record,
    OtaBootObservation &observation
) {
    if (relation == RootRelation::Source) return;
    if (relation == RootRelation::Target) {
        setTargetProtectedState(record, observation);
        return;
    }
    if (relation == RootRelation::Failure) {
        observation.protected_state.status =
            OtaProtectedStateStatus::IoFailure;
        return;
    }
    observation.protected_state.active_digest[0] ^= 0x01U;
}

OtaPartitionIdentity rolePartition(
    Role role,
    const OtaJournalRecord &record
) {
    if (role == Role::Source) return record.transaction.source_partition;
    if (role == Role::Target) return record.transaction.target_partition;
    return otherPartition();
}

bool normalSourceStateForTest(OtaPlatformImageState state) {
    return state == OtaPlatformImageState::Valid ||
        state == OtaPlatformImageState::Undefined;
}

bool exactSelectionLease(
    const OtaJournalRecord &record,
    const OtaBootObservation &observation
) {
    return observation.current_boot_session_nonce != 0 &&
        observation.selection_lease.status ==
            OtaSelectionLeaseStatus::ArmedForCurrentBoot &&
        observation.selection_lease.purpose ==
            OtaSelectionLeasePurpose::SelectTarget &&
        observation.selection_lease.boot_session_nonce ==
            observation.current_boot_session_nonce &&
        observation.selection_lease.journal_generation == record.generation &&
        otaPartitionIdentityEqual(
            observation.selection_lease.destination_partition,
            record.transaction.target_partition) &&
        memcmp(observation.selection_lease.transaction_digest,
               record.transaction.transaction_digest,
               sizeof(observation.selection_lease.transaction_digest)) == 0;
}

bool exactSourceReturnLease(
    const OtaJournalRecord &record,
    const OtaBootObservation &observation
) {
    return observation.current_boot_session_nonce != 0 &&
        observation.selection_lease.status ==
            OtaSelectionLeaseStatus::ArmedForCurrentBoot &&
        observation.selection_lease.purpose ==
            OtaSelectionLeasePurpose::ReturnToSource &&
        observation.selection_lease.boot_session_nonce ==
            observation.current_boot_session_nonce &&
        observation.selection_lease.journal_generation == record.generation &&
        otaPartitionIdentityEqual(
            observation.selection_lease.destination_partition,
            record.transaction.source_partition) &&
        memcmp(observation.selection_lease.transaction_digest,
               record.transaction.transaction_digest,
               sizeof(observation.selection_lease.transaction_digest)) == 0;
}

bool exactSourceRoot(
    const OtaJournalRecord &record,
    const OtaBootObservation &observation
) {
    const uint8_t zero_digest[32] = {};
    return observation.protected_state.status ==
            OtaProtectedStateStatus::Loaded &&
        observation.protected_state.board_identity_provisioned &&
        memcmp(observation.protected_state.board_id,
               record.transaction.board_id,
               sizeof(observation.protected_state.board_id)) == 0 &&
        observation.protected_state.active_generation ==
            record.transaction.persistent_state_generation &&
        memcmp(observation.protected_state.active_digest,
               record.transaction.persistent_state_digest,
               sizeof(observation.protected_state.active_digest)) == 0 &&
        observation.protected_state.installed_software_version ==
            record.transaction.persistent_state_installed_software_version &&
        observation.protected_state.minimum_secure_version ==
            record.transaction.source_minimum_secure_version &&
        !observation.protected_state.ota_pending_confirmation &&
        observation.protected_state.ota_pending_partition ==
            OtaImageSlot::Ota0 &&
        observation.protected_state.ota_pending_software_version == 0 &&
        observation.protected_state.ota_pending_secure_version == 0 &&
        memcmp(observation.protected_state.ota_pending_image_digest,
               zero_digest,
               sizeof(observation.protected_state.ota_pending_image_digest)) == 0;
}

bool rollbackSafeForTest(
    const OtaJournalRecord &record,
    const OtaBootObservation &observation
) {
    const bool source_canonical =
        otaPartitionIdentityEqual(record.transaction.source_partition,
                                  observation.canonical_ota0) ||
        otaPartitionIdentityEqual(record.transaction.source_partition,
                                  observation.canonical_ota1);
    const bool target_canonical =
        otaPartitionIdentityEqual(record.transaction.target_partition,
                                  observation.canonical_ota0) ||
        otaPartitionIdentityEqual(record.transaction.target_partition,
                                  observation.canonical_ota1);
    const bool common = record.phase != OtaJournalPhase::None &&
        record.phase != OtaJournalPhase::Confirmed &&
        observation.status == OtaObservationStatus::Complete &&
        observation.current_boot_session_nonce != 0 &&
        source_canonical && target_canonical &&
        observation.source.evidence_status ==
            OtaImageEvidenceStatus::Verified &&
        otaPartitionIdentityEqual(observation.source.partition,
                                  record.transaction.source_partition) &&
        observation.source.image_size ==
            record.transaction.source_image_size &&
        memcmp(observation.source.image_digest,
               record.transaction.source_image_digest,
               sizeof(observation.source.image_digest)) == 0 &&
        observation.source.software_version ==
            record.transaction.source_software_version &&
        observation.source.secure_version ==
            record.transaction.source_secure_version &&
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete &&
        observation.hardware_secure_floor ==
            record.transaction.source_secure_version &&
        observation.hardware_secure_floor ==
            record.transaction.target_secure_version &&
        exactSourceRoot(record, observation);
    if (!common) return false;

    const bool target_rollback =
        normalSourceStateForTest(observation.source.state) &&
        otaPartitionIdentityEqual(observation.running_partition,
                                  record.transaction.target_partition) &&
        otaPartitionIdentityEqual(observation.boot_partition,
                                  record.transaction.target_partition) &&
        observation.running_state ==
            OtaPlatformImageState::PendingVerify &&
        otaPartitionIdentityEqual(observation.running_image.partition,
                                  record.transaction.target_partition) &&
        observation.running_image.state ==
            OtaPlatformImageState::PendingVerify &&
        otaPartitionIdentityEqual(observation.target.partition,
                                  record.transaction.target_partition) &&
        observation.target.state == OtaPlatformImageState::PendingVerify;
    const bool source_return_rollback =
        record.transaction.kind == OtaTransactionKind::RescueValidation &&
        record.phase == OtaJournalPhase::RescueReturnPrepared &&
        otaPartitionIdentityEqual(observation.running_partition,
                                  record.transaction.source_partition) &&
        otaPartitionIdentityEqual(observation.boot_partition,
                                  record.transaction.source_partition) &&
        observation.running_state ==
            OtaPlatformImageState::PendingVerify &&
        otaPartitionIdentityEqual(observation.running_image.partition,
                                  record.transaction.source_partition) &&
        observation.running_image.state ==
            OtaPlatformImageState::PendingVerify &&
        observation.source.state == OtaPlatformImageState::PendingVerify &&
        observation.target.state == OtaPlatformImageState::Valid;
    return target_rollback || source_return_rollback;
}

bool rollbackTerminalForTest(OtaPlatformImageState state) {
    return state == OtaPlatformImageState::Invalid ||
        state == OtaPlatformImageState::Aborted;
}

bool exactTargetRoot(
    const OtaJournalRecord &record,
    const OtaBootObservation &observation
) {
    const uint8_t zero_digest[32] = {};
    return observation.protected_state.status ==
            OtaProtectedStateStatus::Loaded &&
        observation.protected_state.board_identity_provisioned &&
        memcmp(observation.protected_state.board_id,
               record.transaction.board_id,
               sizeof(observation.protected_state.board_id)) == 0 &&
        observation.protected_state.active_generation ==
            record.transaction.persistent_state_generation + 1U &&
        memcmp(observation.protected_state.active_digest,
               record.transaction.target_persistent_state_digest,
               sizeof(observation.protected_state.active_digest)) == 0 &&
        observation.protected_state.installed_software_version ==
            record.transaction.target_software_version &&
        observation.protected_state.minimum_secure_version ==
            record.transaction.target_secure_version &&
        !observation.protected_state.ota_pending_confirmation &&
        observation.protected_state.ota_pending_partition ==
            OtaImageSlot::Ota0 &&
        observation.protected_state.ota_pending_software_version == 0 &&
        observation.protected_state.ota_pending_secure_version == 0 &&
        memcmp(observation.protected_state.ota_pending_image_digest,
               zero_digest,
               sizeof(observation.protected_state.ota_pending_image_digest)) == 0;
}

bool actionSafetyHolds(
    const OtaJournalRecord &record,
    const OtaBootObservation &observation,
    OtaReconcileAction action
) {
    const bool running_target = otaPartitionIdentityEqual(
        observation.running_partition, record.transaction.target_partition);
    const bool boot_target = otaPartitionIdentityEqual(
        observation.boot_partition, record.transaction.target_partition);
    const bool running_source = otaPartitionIdentityEqual(
        observation.running_partition, record.transaction.source_partition);
    const bool boot_source = otaPartitionIdentityEqual(
        observation.boot_partition, record.transaction.source_partition);
    switch (action) {
        case OtaReconcileAction::PersistBootSelected:
            return record.phase == OtaJournalPhase::ImageVerified &&
                running_source && boot_source &&
                normalSourceStateForTest(observation.source.state) &&
                observation.source.evidence_status ==
                    OtaImageEvidenceStatus::Verified &&
                observation.target.evidence_status ==
                    OtaImageEvidenceStatus::Verified &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::ArmSelectionLease:
            return record.phase == OtaJournalPhase::BootSelected &&
                running_source && boot_source &&
                !exactSelectionLease(record, observation) &&
                (observation.target.state == OtaPlatformImageState::Valid ||
                 observation.target.state ==
                    OtaPlatformImageState::Undefined) &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::SelectTargetBoot:
            return record.phase == OtaJournalPhase::BootSelected &&
                running_source && boot_source &&
                exactSelectionLease(record, observation) &&
                normalSourceStateForTest(observation.source.state) &&
                (observation.target.state == OtaPlatformImageState::Valid ||
                 observation.target.state == OtaPlatformImageState::Invalid ||
                 observation.target.state == OtaPlatformImageState::Aborted ||
                 observation.target.state ==
                    OtaPlatformImageState::Undefined) &&
                observation.target.evidence_status ==
                    OtaImageEvidenceStatus::Verified &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::RebootIntoTarget:
            return record.phase == OtaJournalPhase::BootSelected &&
                running_source && boot_target &&
                observation.target.state == OtaPlatformImageState::New &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::PersistRunningPending:
            return record.phase == OtaJournalPhase::BootSelected &&
                running_target && boot_target &&
                observation.target.state ==
                    OtaPlatformImageState::PendingVerify &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::MarkRunningValid:
            return observation.running_state ==
                    OtaPlatformImageState::PendingVerify &&
                observation.local_health == OtaLocalHealth::Passed &&
                observation.source.evidence_status ==
                    OtaImageEvidenceStatus::Verified &&
                observation.target.evidence_status ==
                    OtaImageEvidenceStatus::Verified &&
                observation.protected_state.active_generation ==
                    record.transaction.persistent_state_generation &&
                exactSourceRoot(record, observation) &&
                ((record.phase == OtaJournalPhase::HealthPassed &&
                  running_target && boot_target &&
                  observation.target.state ==
                      OtaPlatformImageState::PendingVerify) ||
                 (record.transaction.kind ==
                      OtaTransactionKind::RescueValidation &&
                  record.phase ==
                      OtaJournalPhase::RescueReturnPrepared &&
                  running_source && boot_source &&
                  observation.source.state ==
                      OtaPlatformImageState::PendingVerify &&
                  observation.target.state == OtaPlatformImageState::Valid));
        case OtaReconcileAction::PersistHealthPassed:
            return record.phase == OtaJournalPhase::RunningPending &&
                running_target && boot_target &&
                observation.target.state ==
                    OtaPlatformImageState::PendingVerify &&
                observation.local_health == OtaLocalHealth::Passed &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::PersistConfirmed:
            return record.phase == OtaJournalPhase::HealthPassed &&
                running_target && boot_target &&
                observation.running_state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed &&
                (record.transaction.kind ==
                        OtaTransactionKind::RescueToOperational
                    ? exactSourceRoot(record, observation)
                    : exactTargetRoot(record, observation));
        case OtaReconcileAction::ApplyTargetPersistentState:
            return (record.transaction.kind ==
                        OtaTransactionKind::OperationalUpdate ||
                    record.transaction.kind ==
                        OtaTransactionKind::CompatibilityUpdate) &&
                (record.phase == OtaJournalPhase::HealthPassed ||
                    record.phase == OtaJournalPhase::Confirmed) &&
                running_target && boot_target &&
                observation.target.state == OtaPlatformImageState::Valid &&
                (record.phase == OtaJournalPhase::Confirmed ||
                 observation.local_health == OtaLocalHealth::Passed) &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::ResetAfterObservedRollback:
            return record.phase != OtaJournalPhase::None &&
                record.phase != OtaJournalPhase::ImageVerified &&
                record.phase != OtaJournalPhase::Confirmed &&
                running_source && boot_source &&
                !exactSelectionLease(record, observation) &&
                normalSourceStateForTest(observation.source.state) &&
                exactSourceRoot(record, observation) &&
                (observation.target.state == OtaPlatformImageState::Invalid ||
                 observation.target.state == OtaPlatformImageState::Aborted);
        case OtaReconcileAction::RollbackRunningImage:
            return rollbackSafeForTest(record, observation);
        case OtaReconcileAction::RepairJournalRedundancy:
            return observation.journal_quality ==
                OtaJournalQuality::RecoveredCorruptPeer;
        case OtaReconcileAction::ContinueNormalBoot:
            return observation.journal_quality == OtaJournalQuality::Clean &&
                (record.phase == OtaJournalPhase::None ||
                 (record.phase == OtaJournalPhase::Confirmed &&
                  running_target && boot_target &&
                  observation.target.state == OtaPlatformImageState::Valid &&
                  (record.transaction.kind ==
                          OtaTransactionKind::RescueToOperational
                       ? exactSourceRoot(record, observation)
                       : exactTargetRoot(record, observation))) ||
                 (record.transaction.kind ==
                      OtaTransactionKind::RescueValidation &&
                  record.phase == OtaJournalPhase::RescueParked &&
                  running_source && boot_source &&
                  observation.source.state == OtaPlatformImageState::Valid &&
                  observation.target.state == OtaPlatformImageState::Valid &&
                  exactSourceRoot(record, observation)));
        case OtaReconcileAction::PersistRescueReturnPrepared:
            return record.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                record.phase == OtaJournalPhase::HealthPassed &&
                running_target && boot_target &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::ArmSourceReturnLease:
            return record.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                record.phase == OtaJournalPhase::RescueReturnPrepared &&
                running_target && boot_target &&
                normalSourceStateForTest(observation.source.state) &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed &&
                !exactSourceReturnLease(record, observation) &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::SelectSourceBoot:
            return record.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                record.phase == OtaJournalPhase::RescueReturnPrepared &&
                running_target && boot_target &&
                normalSourceStateForTest(observation.source.state) &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed &&
                exactSourceReturnLease(record, observation) &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::RebootIntoSource:
            return record.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                record.phase == OtaJournalPhase::RescueReturnPrepared &&
                running_target && boot_source &&
                observation.source.state == OtaPlatformImageState::New &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::PersistRescueParked:
            return record.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                record.phase == OtaJournalPhase::RescueReturnPrepared &&
                running_source && boot_source &&
                observation.source.state == OtaPlatformImageState::Valid &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::PersistRescueMaintenance:
            return record.transaction.kind ==
                    OtaTransactionKind::
                        EnterParkedRescueForMaintenance &&
                record.phase == OtaJournalPhase::HealthPassed &&
                running_target && boot_target &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::PersistRescueRecoveryMaintenance:
            return record.transaction.kind ==
                    OtaTransactionKind::RescueToOperational &&
                (record.phase == OtaJournalPhase::BootSelected ||
                 record.phase == OtaJournalPhase::RunningPending ||
                 record.phase == OtaJournalPhase::HealthPassed) &&
                running_source && boot_source &&
                observation.source.state == OtaPlatformImageState::Valid &&
                rollbackTerminalForTest(observation.target.state) &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::PersistRescueReturnRecoveryMaintenance:
            return record.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                record.phase == OtaJournalPhase::RescueReturnPrepared &&
                running_target && boot_target &&
                rollbackTerminalForTest(observation.source.state) &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed &&
                exactSourceRoot(record, observation);
        case OtaReconcileAction::ContinueRescueMaintenance:
            return observation.local_health == OtaLocalHealth::Passed &&
                exactSourceRoot(record, observation) &&
                ((record.transaction.kind ==
                      OtaTransactionKind::
                          EnterParkedRescueForMaintenance &&
                  record.phase == OtaJournalPhase::RescueMaintenance &&
                  running_target && boot_target &&
                  observation.target.state == OtaPlatformImageState::Valid &&
                  observation.target.capability.role ==
                      OtaImageRole::V5RescueMigrator) ||
                 (record.transaction.kind ==
                      OtaTransactionKind::RescueToOperational &&
                  record.phase ==
                      OtaJournalPhase::RescueRecoveryMaintenance &&
                  running_source && boot_source &&
                  observation.source.state == OtaPlatformImageState::Valid &&
                  observation.source.capability.role ==
                      OtaImageRole::V5RescueMigrator &&
                  rollbackTerminalForTest(observation.target.state)) ||
                 (record.transaction.kind ==
                      OtaTransactionKind::RescueValidation &&
                  record.phase ==
                      OtaJournalPhase::RescueReturnRecoveryMaintenance &&
                  running_target && boot_target &&
                  observation.target.state == OtaPlatformImageState::Valid &&
                  observation.target.capability.role ==
                      OtaImageRole::V5RescueMigrator &&
                  rollbackTerminalForTest(observation.source.state)));
        case OtaReconcileAction::ContinueRescueValidationWrite: {
            uint8_t zero_digest[32] = {};
            uint8_t zero_product_id[16] = {};
            const OtaImageCapabilityBinding &capability =
                observation.target.capability;
            const bool disposable_target =
                observation.target.evidence_status ==
                    OtaImageEvidenceStatus::Unavailable &&
                otaPartitionIdentityEqual(
                    observation.target.partition,
                    record.transaction.target_partition) &&
                (observation.target.state == OtaPlatformImageState::Valid ||
                 observation.target.state ==
                    OtaPlatformImageState::Undefined ||
                 observation.target.state == OtaPlatformImageState::Invalid ||
                 observation.target.state == OtaPlatformImageState::Aborted) &&
                observation.target.image_size == 0 &&
                observation.target.software_version == 0 &&
                observation.target.secure_version == 0 &&
                memcmp(observation.target.image_digest, zero_digest,
                       sizeof(zero_digest)) == 0 &&
                memcmp(capability.product_id, zero_product_id,
                       sizeof(zero_product_id)) == 0 &&
                capability.role == static_cast<OtaImageRole>(0) &&
                capability.reader_abi == 0 &&
                capability.writer_schema == 0 &&
                capability.readable_schema_mask == 0 &&
                capability.journal_abi == 0 &&
                capability.authority_abi == 0 &&
                capability.feature_mask == 0 &&
                capability.verified_image_length == 0;
            return record.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                record.phase ==
                    OtaJournalPhase::RescueValidationTargetWriteIntent &&
                running_source && boot_source && !running_target &&
                !boot_target &&
                observation.source.state == OtaPlatformImageState::Valid &&
                observation.source.capability.role ==
                    OtaImageRole::CompatibilityOperational &&
                observation.local_health == OtaLocalHealth::Passed &&
                exactSourceRoot(record, observation) && disposable_target;
        }
        case OtaReconcileAction::AwaitLocalHealth:
        case OtaReconcileAction::Quarantine:
            return true;
    }
    // A newly added enum value must acquire an explicit safety predicate above;
    // otherwise the exhaustive state-space test would silently bless it.
    return false;
}

OtaReconcileDecision oracleDecision(
    OtaReconcileAction action,
    OtaReconcileReason reason = OtaReconcileReason::Consistent
) {
    return {action, reason};
}

bool oraclePreselectionState(OtaPlatformImageState state) {
    return state == OtaPlatformImageState::Valid ||
        state == OtaPlatformImageState::Invalid ||
        state == OtaPlatformImageState::Aborted ||
        state == OtaPlatformImageState::Undefined;
}

bool oraclePhaseMayHaveSelectedTarget(OtaJournalPhase phase) {
    switch (phase) {
        case OtaJournalPhase::BootSelected:
        case OtaJournalPhase::RunningPending:
        case OtaJournalPhase::HealthPassed:
        case OtaJournalPhase::Confirmed:
        case OtaJournalPhase::RescueReturnPrepared:
        case OtaJournalPhase::RescueParked:
        case OtaJournalPhase::RescueMaintenance:
        case OtaJournalPhase::RescueRecoveryMaintenance:
        case OtaJournalPhase::RescueReturnRecoveryMaintenance:
            return true;
        case OtaJournalPhase::None:
        case OtaJournalPhase::ImageVerified:
        case OtaJournalPhase::TargetWriteIntent:
        case OtaJournalPhase::RescueValidationTargetWriteIntent:
            return false;
    }
    return false;
}

bool oracleRootIsFinalTarget(
    OtaTransactionKind kind,
    RootRelation relation
) {
    return relation == RootRelation::Target &&
        (kind == OtaTransactionKind::OperationalUpdate ||
         kind == OtaTransactionKind::CompatibilityUpdate);
}

// Independent table oracle for the normalized state-space dimensions below.
// It intentionally does not inspect OtaBootObservation and does not call any
// reconciliation helper.  The fixture guarantees canonical images/capability,
// board, floor and nonzero boot identity; every varied dimension is explicit.
OtaReconcileDecision exhaustiveOracle(
    OtaTransactionKind kind,
    OtaJournalPhase phase,
    Role running_role,
    Role boot_role,
    OtaPlatformImageState source_state,
    OtaPlatformImageState target_state,
    OtaLocalHealth health,
    RootRelation root_relation,
    OtaJournalQuality quality,
    bool lease_present,
    OtaSelectionLeasePurpose lease_purpose
) {
    const bool running_source = running_role == Role::Source;
    const bool running_target = running_role == Role::Target;
    const bool boot_source = boot_role == Role::Source;
    const bool boot_target = boot_role == Role::Target;
    const bool source_root = root_relation == RootRelation::Source;
    const bool target_root = oracleRootIsFinalTarget(kind, root_relation);
    const bool source_normal = normalSourceStateForTest(source_state);
    const bool target_terminal = rollbackTerminalForTest(target_state);
    const bool target_lease = lease_present &&
        lease_purpose == OtaSelectionLeasePurpose::SelectTarget;
    const bool source_lease = lease_present &&
        lease_purpose == OtaSelectionLeasePurpose::ReturnToSource;

    const bool ordinary_rollback_safe = phase != OtaJournalPhase::None &&
        phase != OtaJournalPhase::Confirmed && source_root && source_normal &&
        running_target && boot_target &&
        target_state == OtaPlatformImageState::PendingVerify;
    const bool return_rollback_safe =
        kind == OtaTransactionKind::RescueValidation &&
        phase == OtaJournalPhase::RescueReturnPrepared && source_root &&
        running_source && boot_source &&
        source_state == OtaPlatformImageState::PendingVerify &&
        target_state == OtaPlatformImageState::Valid;
    const auto fail_closed = [&](OtaReconcileReason reason) {
        return ordinary_rollback_safe || return_rollback_safe
            ? oracleDecision(OtaReconcileAction::RollbackRunningImage, reason)
            : oracleDecision(OtaReconcileAction::Quarantine, reason);
    };

    OtaReconcileDecision base = oracleDecision(
        OtaReconcileAction::Quarantine,
        OtaReconcileReason::PlatformStateMismatch);

    if (phase == OtaJournalPhase::None) {
        const OtaPlatformImageState running_state = running_source
            ? source_state : target_state;
        if (running_state == OtaPlatformImageState::PendingVerify) {
            base = oracleDecision(
                OtaReconcileAction::Quarantine,
                OtaReconcileReason::UntrackedPendingImage);
        } else {
            // NONE has no transaction root.  The fixture's Source/Mismatch
            // protected views retain source software, while Target carries
            // target software; an arbitrary nonzero digest remains a valid
            // idle root.  Failure is the only unavailable protected view.
            const bool protected_software_matches_running =
                (root_relation == RootRelation::Target && running_target) ||
                ((root_relation == RootRelation::Source ||
                  root_relation == RootRelation::Mismatch) &&
                 running_source);
            const bool exact_idle_identity = running_role != Role::Other &&
                running_role == boot_role &&
                root_relation != RootRelation::Failure &&
                protected_software_matches_running;
            if (!exact_idle_identity) {
                base = oracleDecision(
                    OtaReconcileAction::Quarantine,
                    OtaReconcileReason::IdentityMismatch);
            } else {
                base = normalSourceStateForTest(running_state)
                    ? oracleDecision(OtaReconcileAction::ContinueNormalBoot)
                    : oracleDecision(
                        OtaReconcileAction::Quarantine,
                        OtaReconcileReason::PlatformStateMismatch);
            }
        }
    } else if (running_role == Role::Other) {
        base = fail_closed(OtaReconcileReason::PlatformStateMismatch);
    } else {
        const bool rollback_observed =
            oraclePhaseMayHaveSelectedTarget(phase) &&
            phase != OtaJournalPhase::Confirmed &&
            phase != OtaJournalPhase::RescueRecoveryMaintenance &&
            !target_lease && !source_lease && running_source && boot_source &&
            source_normal && target_terminal && source_root;
        if (rollback_observed) {
            base = kind == OtaTransactionKind::RescueToOperational
                ? (source_state == OtaPlatformImageState::Valid
                    ? oracleDecision(
                        OtaReconcileAction::
                            PersistRescueRecoveryMaintenance,
                        OtaReconcileReason::RollbackObserved)
                    : oracleDecision(
                        OtaReconcileAction::Quarantine,
                        OtaReconcileReason::PlatformStateMismatch))
                : oracleDecision(
                    OtaReconcileAction::ResetAfterObservedRollback,
                    OtaReconcileReason::RollbackObserved);
        } else if (phase != OtaJournalPhase::RescueReturnPrepared &&
                   phase != OtaJournalPhase::
                        RescueReturnRecoveryMaintenance &&
                   !source_normal) {
            base = fail_closed(OtaReconcileReason::PlatformStateMismatch);
        } else if ((phase == OtaJournalPhase::ImageVerified ||
                    phase == OtaJournalPhase::BootSelected ||
                    phase == OtaJournalPhase::RunningPending) &&
                   !source_root) {
            base = fail_closed(OtaReconcileReason::ProtectedStateMismatch);
        } else {
            switch (phase) {
                case OtaJournalPhase::ImageVerified:
                    base = running_source && boot_source && source_normal &&
                            oraclePreselectionState(target_state)
                        ? oracleDecision(
                            OtaReconcileAction::PersistBootSelected)
                        : fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    break;
                case OtaJournalPhase::BootSelected:
                    if (running_source && boot_source && source_normal) {
                        if (target_lease &&
                            oraclePreselectionState(target_state)) {
                            base = oracleDecision(
                                OtaReconcileAction::SelectTargetBoot);
                        } else if (!target_lease &&
                                   (target_state ==
                                        OtaPlatformImageState::Valid ||
                                    target_state ==
                                        OtaPlatformImageState::Undefined)) {
                            base = oracleDecision(
                                OtaReconcileAction::ArmSelectionLease);
                        } else {
                            base = fail_closed(
                                OtaReconcileReason::PlatformStateMismatch);
                        }
                    } else if (running_source && boot_target &&
                               target_state == OtaPlatformImageState::New) {
                        base = oracleDecision(
                            OtaReconcileAction::RebootIntoTarget);
                    } else if (running_target && boot_target &&
                               target_state ==
                                    OtaPlatformImageState::PendingVerify) {
                        base = oracleDecision(
                            OtaReconcileAction::PersistRunningPending);
                    } else {
                        base = fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    }
                    break;
                case OtaJournalPhase::RunningPending:
                    if (!running_target || !boot_target ||
                        target_state != OtaPlatformImageState::PendingVerify) {
                        base = fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    } else if (health == OtaLocalHealth::Failed) {
                        base = fail_closed(
                            OtaReconcileReason::LocalHealthFailed);
                    } else {
                        base = health == OtaLocalHealth::Passed
                            ? oracleDecision(
                                OtaReconcileAction::PersistHealthPassed)
                            : oracleDecision(
                                OtaReconcileAction::AwaitLocalHealth);
                    }
                    break;
                case OtaJournalPhase::HealthPassed:
                    if (!running_target || !boot_target) {
                        base = fail_closed(
                            OtaReconcileReason::IdentityMismatch);
                    } else if (target_state ==
                               OtaPlatformImageState::PendingVerify) {
                        if (!source_root) {
                            base = fail_closed(
                                OtaReconcileReason::ProtectedStateMismatch);
                        } else if (health == OtaLocalHealth::Failed) {
                            base = fail_closed(
                                OtaReconcileReason::LocalHealthFailed);
                        } else {
                            base = health == OtaLocalHealth::Passed
                                ? oracleDecision(
                                    OtaReconcileAction::MarkRunningValid)
                                : oracleDecision(
                                    OtaReconcileAction::AwaitLocalHealth);
                        }
                    } else if (target_state ==
                               OtaPlatformImageState::Valid) {
                        if (health == OtaLocalHealth::Pending) {
                            base = oracleDecision(
                                OtaReconcileAction::AwaitLocalHealth);
                        } else if (health == OtaLocalHealth::Failed) {
                            base = oracleDecision(
                                OtaReconcileAction::Quarantine,
                                OtaReconcileReason::LocalHealthFailed);
                        } else if (kind ==
                                   OtaTransactionKind::RescueValidation) {
                            base = source_root
                                ? oracleDecision(
                                    OtaReconcileAction::
                                        PersistRescueReturnPrepared)
                                : fail_closed(OtaReconcileReason::
                                    ProtectedStateMismatch);
                        } else if (kind == OtaTransactionKind::
                                   EnterParkedRescueForMaintenance) {
                            base = source_root
                                ? oracleDecision(
                                    OtaReconcileAction::
                                        PersistRescueMaintenance)
                                : fail_closed(OtaReconcileReason::
                                    ProtectedStateMismatch);
                        } else if (kind ==
                                   OtaTransactionKind::RescueToOperational) {
                            base = source_root
                                ? oracleDecision(
                                    OtaReconcileAction::PersistConfirmed)
                                : fail_closed(OtaReconcileReason::
                                    ProtectedStateMismatch);
                        } else if (source_root) {
                            base = oracleDecision(
                                OtaReconcileAction::
                                    ApplyTargetPersistentState);
                        } else if (target_root) {
                            base = oracleDecision(
                                OtaReconcileAction::PersistConfirmed);
                        } else {
                            base = fail_closed(OtaReconcileReason::
                                ProtectedStateMismatch);
                        }
                    } else {
                        base = fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    }
                    break;
                case OtaJournalPhase::Confirmed:
                    if (!running_target || !boot_target ||
                        target_state != OtaPlatformImageState::Valid) {
                        base = fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    } else if (kind ==
                               OtaTransactionKind::RescueToOperational) {
                        base = source_root
                            ? oracleDecision(
                                OtaReconcileAction::ContinueNormalBoot)
                            : fail_closed(OtaReconcileReason::
                                ProtectedStateMismatch);
                    } else if (source_root) {
                        base = oracleDecision(
                            OtaReconcileAction::ApplyTargetPersistentState);
                    } else if (target_root) {
                        base = oracleDecision(
                            OtaReconcileAction::ContinueNormalBoot);
                    } else {
                        base = fail_closed(
                            OtaReconcileReason::ProtectedStateMismatch);
                    }
                    break;
                case OtaJournalPhase::RescueReturnPrepared:
                    if (kind != OtaTransactionKind::RescueValidation ||
                        target_state != OtaPlatformImageState::Valid ||
                        !source_root) {
                        base = fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    } else if (running_target && boot_target &&
                               rollbackTerminalForTest(source_state)) {
                        base = health == OtaLocalHealth::Failed
                            ? oracleDecision(
                                OtaReconcileAction::Quarantine,
                                OtaReconcileReason::LocalHealthFailed)
                            : health == OtaLocalHealth::Passed
                                ? oracleDecision(
                                    OtaReconcileAction::
                                        PersistRescueReturnRecoveryMaintenance,
                                    OtaReconcileReason::RollbackObserved)
                                : oracleDecision(
                                    OtaReconcileAction::AwaitLocalHealth);
                    } else if (running_target && boot_target &&
                               source_normal &&
                               health == OtaLocalHealth::Passed) {
                        base = source_lease
                            ? oracleDecision(
                                OtaReconcileAction::SelectSourceBoot)
                            : oracleDecision(
                                OtaReconcileAction::ArmSourceReturnLease);
                    } else if (running_target && boot_source &&
                               source_state == OtaPlatformImageState::New &&
                               health == OtaLocalHealth::Passed) {
                        base = oracleDecision(
                            OtaReconcileAction::RebootIntoSource);
                    } else if (running_source && boot_source &&
                               source_state ==
                                    OtaPlatformImageState::PendingVerify) {
                        base = health == OtaLocalHealth::Failed
                            ? oracleDecision(
                                OtaReconcileAction::RollbackRunningImage,
                                OtaReconcileReason::LocalHealthFailed)
                            : health == OtaLocalHealth::Passed
                                ? oracleDecision(
                                    OtaReconcileAction::MarkRunningValid)
                                : oracleDecision(
                                    OtaReconcileAction::AwaitLocalHealth);
                    } else if (running_source && boot_source &&
                               source_state == OtaPlatformImageState::Valid &&
                               health == OtaLocalHealth::Passed) {
                        base = oracleDecision(
                            OtaReconcileAction::PersistRescueParked);
                    } else {
                        base = fail_closed(OtaReconcileReason::IdentityMismatch);
                    }
                    break;
                case OtaJournalPhase::RescueParked:
                    base = kind == OtaTransactionKind::RescueValidation &&
                            running_source && boot_source &&
                            source_state == OtaPlatformImageState::Valid &&
                            target_state == OtaPlatformImageState::Valid &&
                            source_root
                        ? oracleDecision(
                            OtaReconcileAction::ContinueNormalBoot)
                        : fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    break;
                case OtaJournalPhase::RescueMaintenance:
                    base = kind == OtaTransactionKind::
                                EnterParkedRescueForMaintenance &&
                            running_target && boot_target &&
                            target_state == OtaPlatformImageState::Valid &&
                            source_root && health == OtaLocalHealth::Passed
                        ? oracleDecision(
                            OtaReconcileAction::ContinueRescueMaintenance)
                        : fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    break;
                case OtaJournalPhase::RescueRecoveryMaintenance:
                    if (kind == OtaTransactionKind::RescueToOperational &&
                        running_source && boot_source && target_terminal &&
                        source_state == OtaPlatformImageState::Valid &&
                        source_root) {
                        base = health == OtaLocalHealth::Failed
                            ? oracleDecision(
                                OtaReconcileAction::Quarantine,
                                OtaReconcileReason::LocalHealthFailed)
                            : health == OtaLocalHealth::Passed
                                ? oracleDecision(
                                    OtaReconcileAction::
                                        ContinueRescueMaintenance)
                                : oracleDecision(
                                    OtaReconcileAction::AwaitLocalHealth);
                    } else {
                        base = fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    }
                    break;
                case OtaJournalPhase::RescueReturnRecoveryMaintenance:
                    if (kind == OtaTransactionKind::RescueValidation &&
                        running_target && boot_target &&
                        rollbackTerminalForTest(source_state) &&
                        target_state == OtaPlatformImageState::Valid &&
                        source_root) {
                        base = health == OtaLocalHealth::Failed
                            ? oracleDecision(
                                OtaReconcileAction::Quarantine,
                                OtaReconcileReason::LocalHealthFailed)
                            : health == OtaLocalHealth::Passed
                                ? oracleDecision(
                                    OtaReconcileAction::
                                        ContinueRescueMaintenance)
                                : oracleDecision(
                                    OtaReconcileAction::AwaitLocalHealth);
                    } else {
                        base = fail_closed(
                            OtaReconcileReason::PlatformStateMismatch);
                    }
                    break;
                case OtaJournalPhase::TargetWriteIntent:
                case OtaJournalPhase::RescueValidationTargetWriteIntent:
                    // The table oracle does not synthesize the strict empty
                    // target-evidence shape used by this phase. Dedicated
                    // tests above cover its retry-only behavior.
                    base = fail_closed(
                        OtaReconcileReason::PlatformStateMismatch);
                    break;
                case OtaJournalPhase::None:
                    break;
            }
        }
    }

    if (quality == OtaJournalQuality::Clean ||
        base.action == OtaReconcileAction::AwaitLocalHealth ||
        base.action == OtaReconcileAction::RollbackRunningImage ||
        base.action == OtaReconcileAction::ResetAfterObservedRollback ||
        base.action == OtaReconcileAction::Quarantine) {
        return base;
    }
    return oracleDecision(OtaReconcileAction::RepairJournalRedundancy);
}

bool decisionEquals(
    const OtaReconcileDecision &left,
    const OtaReconcileDecision &right
) {
    return left.action == right.action && left.reason == right.reason;
}

bool rescueValidationActionIs(
    const OtaJournalRecord &record,
    const OtaBootObservation &observation,
    OtaReconcileAction expected
) {
    const OtaReconcileAction actual =
        reconcileOtaBoot(record, observation).action;
    return record.transaction.kind == OtaTransactionKind::RescueValidation &&
        actual != OtaReconcileAction::ApplyTargetPersistentState &&
        actual == expected;
}

bool maintenanceEntryActionIs(
    const OtaJournalRecord &record,
    const OtaBootObservation &observation,
    OtaReconcileAction expected
) {
    const OtaReconcileAction actual =
        reconcileOtaBoot(record, observation).action;
    return record.transaction.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance &&
        exactSourceRoot(record, observation) &&
        actual != OtaReconcileAction::ApplyTargetPersistentState &&
        actual == expected;
}

bool terminalReceiptRequiresPassedHealth(
    const OtaJournalRecord &record,
    const OtaBootObservation &terminal_observation
) {
    OtaBootObservation observation = terminal_observation;
    observation.local_health = OtaLocalHealth::Passed;
    OtaTerminalReceipt receipt = {};
    if (!makeOtaTerminalReceipt(record, observation, receipt)) return false;
    const OtaLocalHealth denied_health[] = {
        OtaLocalHealth::Pending,
        OtaLocalHealth::Failed,
    };
    for (OtaLocalHealth health : denied_health) {
        observation = terminal_observation;
        observation.local_health = health;
        if (makeOtaTerminalReceipt(record, observation, receipt)) return false;
    }
    return true;
}

} // namespace

bool testOtaReconciliationTable() {
    OtaJournalRecord none = journalRecord(OtaJournalPhase::None);
    OtaBootObservation idle = {};
    idle.status = OtaObservationStatus::Complete;
    idle.journal_quality = OtaJournalQuality::Clean;
    idle.current_boot_session_nonce = UINT64_C(0xC2A00001);
    idle.canonical_ota0 = {
        OtaImageSlot::Ota0, UINT32_C(0x030000), UINT32_C(0x400000),
    };
    idle.canonical_ota1 = {
        OtaImageSlot::Ota1, UINT32_C(0x430000), UINT32_C(0x400000),
    };
    idle.running_partition = {
        OtaImageSlot::Ota0, UINT32_C(0x030000), UINT32_C(0x400000),
    };
    idle.boot_partition = idle.running_partition;
    idle.running_state = OtaPlatformImageState::Valid;
    uint8_t idle_digest[32] = {};
    fillBytes(idle_digest, sizeof(idle_digest), 0x81U);
    idle.running_image = observedImage(
        idle.running_partition, UINT32_C(0x101000), idle_digest,
        10, 3, OtaPlatformImageState::Valid,
        imageCapability(OtaImageRole::V5Operational, UINT32_C(0x101000)));
    idle.protected_state.status = OtaProtectedStateStatus::Loaded;
    idle.protected_state.board_identity_provisioned = true;
    fillBytes(idle.protected_state.board_id,
              sizeof(idle.protected_state.board_id), 0x21U);
    idle.protected_state.active_generation = 1;
    fillBytes(idle.protected_state.active_digest,
              sizeof(idle.protected_state.active_digest), 0x91U);
    idle.protected_state.installed_software_version = 10;
    idle.protected_state.minimum_secure_version = 3;
    idle.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    idle.hardware_secure_floor = 3;
    RL_CHECK_EQ(reconcileOtaBoot(none, idle).action,
                OtaReconcileAction::ContinueNormalBoot);

    // The one-time compatibility bridge is authorized only from exact schema-2
    // logical NONE with a freshly measured role-1 VALID image, empty pending
    // state, and value-bearing hardware-floor and protected-root evidence.
    RL_CHECK_EQ(none.schema_version, kOtaJournalSchemaVersion);
    RL_CHECK_EQ(none.generation, 0U);
    RL_CHECK_EQ(validateOtaJournalRecord(none), OtaJournalStatus::Ok);
    OtaBootObservation bridge_observation = idle;
    bridge_observation.running_image.capability = imageCapability(
        OtaImageRole::CompatibilityOperational,
        bridge_observation.running_image.image_size);
    bridge_observation.local_health = OtaLocalHealth::Passed;
    OtaCompatibilityBridgeProof bridge_proof = {};
    RL_CHECK(makeOtaCompatibilityBridgeProof(
        none, bridge_observation, bridge_proof));
    RL_CHECK_EQ(bridge_proof.journal_schema_version,
                kOtaJournalSchemaVersion);
    RL_CHECK_EQ(bridge_proof.journal_generation, 0U);
    RL_CHECK_EQ(bridge_proof.boot_session_nonce,
                bridge_observation.current_boot_session_nonce);
    RL_CHECK_EQ(bridge_proof.compatibility_image.capability.role,
                OtaImageRole::CompatibilityOperational);
    RL_CHECK_EQ(bridge_proof.compatibility_image.state,
                OtaTerminalImageState::Valid);
    RL_CHECK_EQ(bridge_proof.compatibility_image.image_size,
                bridge_observation.running_image.image_size);
    RL_CHECK(memcmp(bridge_proof.compatibility_image.image_digest,
                    bridge_observation.running_image.image_digest,
                    sizeof(bridge_proof.compatibility_image.image_digest)) == 0);
    RL_CHECK_EQ(bridge_proof.hardware_secure_floor,
                bridge_observation.hardware_secure_floor);
    RL_CHECK_EQ(bridge_proof.persistent_state_generation,
                bridge_observation.protected_state.active_generation);
    RL_CHECK(memcmp(bridge_proof.persistent_state_digest,
                    bridge_observation.protected_state.active_digest,
                    sizeof(bridge_proof.persistent_state_digest)) == 0);
    RL_CHECK_EQ(bridge_proof.persistent_installed_software_version,
                bridge_observation.protected_state.installed_software_version);
    RL_CHECK_EQ(bridge_proof.persistent_minimum_secure_version,
                bridge_observation.protected_state.minimum_secure_version);

    OtaBootObservation bridge_negative = bridge_observation;
    bridge_negative.protected_state.ota_pending_confirmation = true;
    RL_CHECK(!makeOtaCompatibilityBridgeProof(
        none, bridge_negative, bridge_proof));
    bridge_negative = bridge_observation;
    bridge_negative.running_image.capability = imageCapability(
        OtaImageRole::V5Operational,
        bridge_negative.running_image.image_size);
    RL_CHECK_EQ(reconcileOtaBoot(none, bridge_negative).action,
                OtaReconcileAction::ContinueNormalBoot);
    RL_CHECK(!makeOtaCompatibilityBridgeProof(
        none, bridge_negative, bridge_proof));
    bridge_negative = bridge_observation;
    bridge_negative.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Unknown;
    RL_CHECK(!makeOtaCompatibilityBridgeProof(
        none, bridge_negative, bridge_proof));
    bridge_negative = bridge_observation;
    bridge_negative.local_health = OtaLocalHealth::Failed;
    RL_CHECK(!makeOtaCompatibilityBridgeProof(
        none, bridge_negative, bridge_proof));

    idle.running_state = OtaPlatformImageState::Undefined;
    idle.running_image.state = OtaPlatformImageState::Undefined;
    RL_CHECK_EQ(reconcileOtaBoot(none, idle).action,
                OtaReconcileAction::ContinueNormalBoot);
    idle.running_state = OtaPlatformImageState::PendingVerify;
    idle.running_image.state = OtaPlatformImageState::PendingVerify;
    RL_CHECK_EQ(reconcileOtaBoot(none, idle).action,
                OtaReconcileAction::Quarantine);
    idle.running_state = OtaPlatformImageState::Valid;
    idle.running_image.state = OtaPlatformImageState::Valid;
    idle.boot_partition = otherPartition();
    RL_CHECK_EQ(reconcileOtaBoot(none, idle).action,
                OtaReconcileAction::Quarantine);
    idle.boot_partition = idle.running_partition;
    idle.protected_state.status = OtaProtectedStateStatus::Missing;
    RL_CHECK_EQ(reconcileOtaBoot(none, idle).action,
                OtaReconcileAction::Quarantine);
    idle.protected_state.status = OtaProtectedStateStatus::Loaded;
    idle.running_partition = otherPartition();
    idle.boot_partition = idle.running_partition;
    idle.running_image.partition = idle.running_partition;
    RL_CHECK_EQ(reconcileOtaBoot(none, idle).action,
                OtaReconcileAction::Quarantine);

    OtaJournalRecord image = journalRecord(OtaJournalPhase::ImageVerified);
    OtaBootObservation observation = sourceObservation(image);
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::PersistBootSelected);
    observation.journal_quality = OtaJournalQuality::RecoveredCorruptPeer;
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::RepairJournalRedundancy);
    observation.journal_quality = OtaJournalQuality::Clean;
    const OtaPlatformImageState stale_inactive_states[] = {
        OtaPlatformImageState::Valid,
        OtaPlatformImageState::Invalid,
        OtaPlatformImageState::Aborted,
    };
    for (OtaPlatformImageState stale_state : stale_inactive_states) {
        observation = sourceObservation(image, stale_state);
        RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                    OtaReconcileAction::PersistBootSelected);
    }
    observation.boot_partition = image.transaction.target_partition;
    observation.target.state = OtaPlatformImageState::New;
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::Quarantine);
    observation = targetObservation(image, OtaPlatformImageState::PendingVerify);
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::RollbackRunningImage);

    OtaJournalRecord boot = journalRecord(OtaJournalPhase::BootSelected);
    observation = sourceObservation(boot, OtaPlatformImageState::Undefined);
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::ArmSelectionLease);
    armSelectionLease(boot, observation);
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::SelectTargetBoot);
    observation.journal_quality = OtaJournalQuality::RecoveredCorruptPeer;
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::RepairJournalRedundancy);

    // A stale terminal inactive-slot state may be selected only by the
    // same-boot lease immediately following write-ahead intent.  Losing that
    // lease conservatively abandons the update instead of boot-looping.
    observation = sourceObservation(boot, OtaPlatformImageState::Aborted);
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::ResetAfterObservedRollback);
    armSelectionLease(boot, observation);
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::SelectTargetBoot);
    observation.selection_lease.boot_session_nonce ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::ResetAfterObservedRollback);

    observation = sourceObservation(boot, OtaPlatformImageState::Valid);
    armSelectionLease(boot, observation);
    ++observation.selection_lease.journal_generation;
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::ArmSelectionLease);
    armSelectionLease(boot, observation);
    observation.selection_lease.transaction_digest[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::ArmSelectionLease);
    armSelectionLease(boot, observation);
    observation.current_boot_session_nonce = 0;
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::Quarantine);

    observation = sourceObservation(boot, OtaPlatformImageState::New);
    observation.boot_partition = boot.transaction.target_partition;
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::RebootIntoTarget);
    observation = targetObservation(boot, OtaPlatformImageState::PendingVerify);
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::PersistRunningPending);

    observation = targetObservation(boot, OtaPlatformImageState::PendingVerify);
    observation.source.state = OtaPlatformImageState::Invalid;
    RL_CHECK_EQ(reconcileOtaBoot(boot, observation).action,
                OtaReconcileAction::Quarantine);

    OtaJournalRecord running = journalRecord(OtaJournalPhase::RunningPending);
    observation = targetObservation(running,
                                    OtaPlatformImageState::PendingVerify);
    RL_CHECK_EQ(reconcileOtaBoot(running, observation).action,
                OtaReconcileAction::AwaitLocalHealth);
    observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(reconcileOtaBoot(running, observation).action,
                OtaReconcileAction::PersistHealthPassed);
    observation.local_health = OtaLocalHealth::Failed;
    RL_CHECK_EQ(reconcileOtaBoot(running, observation).action,
                OtaReconcileAction::RollbackRunningImage);

    const OtaJournalPhase rollback_phases[] = {
        OtaJournalPhase::BootSelected,
        OtaJournalPhase::RunningPending,
        OtaJournalPhase::HealthPassed,
    };
    for (OtaJournalPhase phase : rollback_phases) {
        OtaJournalRecord rolled = journalRecord(phase);
        observation = sourceObservation(
            rolled, OtaPlatformImageState::Aborted);
        const OtaReconcileDecision rolled_decision = reconcileOtaBoot(
            rolled, observation);
        RL_CHECK_EQ(rolled_decision.action,
                    OtaReconcileAction::ResetAfterObservedRollback);
        observation.journal_quality =
            OtaJournalQuality::RecoveredCorruptPeer;
        RL_CHECK_EQ(reconcileOtaBoot(rolled, observation).action,
                    OtaReconcileAction::ResetAfterObservedRollback);
        OtaRollbackProof proof = {};
        RL_CHECK(makeOtaRollbackProof(rolled, observation, proof));
        RL_CHECK(proof.valid());
    }

    OtaJournalRecord health = journalRecord(OtaJournalPhase::HealthPassed);
    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    observation.local_health = OtaLocalHealth::Pending;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::AwaitLocalHealth);
    observation.local_health = OtaLocalHealth::Failed;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::RollbackRunningImage);
    observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::MarkRunningValid);
    observation.journal_quality = OtaJournalQuality::RecoveredCorruptPeer;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::RepairJournalRedundancy);
    observation.journal_quality = OtaJournalQuality::Clean;
    observation = targetObservation(health, OtaPlatformImageState::Valid);
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::AwaitLocalHealth);
    observation.local_health = OtaLocalHealth::Failed;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);
    observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::ApplyTargetPersistentState);
    setTargetProtectedState(health, observation);
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::PersistConfirmed);

    OtaJournalRecord confirmed = journalRecord(OtaJournalPhase::Confirmed);
    observation = targetObservation(confirmed, OtaPlatformImageState::Valid);
    RL_CHECK_EQ(reconcileOtaBoot(confirmed, observation).action,
                OtaReconcileAction::ApplyTargetPersistentState);
    setTargetProtectedState(confirmed, observation);
    RL_CHECK_EQ(reconcileOtaBoot(confirmed, observation).action,
                OtaReconcileAction::ContinueNormalBoot);
    OtaBootObservation confirmed_pending = targetObservation(
        confirmed, OtaPlatformImageState::PendingVerify);
    setTargetProtectedState(confirmed, confirmed_pending);
    confirmed_pending.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(reconcileOtaBoot(confirmed, confirmed_pending).action,
                OtaReconcileAction::Quarantine);
    OtaConfirmedResetProof confirmed_proof = {};
    RL_CHECK(makeOtaConfirmedResetProof(
        confirmed, observation, confirmed_proof));
    RL_CHECK_EQ(confirmed_proof.persistent_state_generation,
                confirmed.transaction.persistent_state_generation + 1U);
    RL_CHECK(memcmp(confirmed_proof.persistent_state_digest,
                    confirmed.transaction.target_persistent_state_digest,
                    sizeof(confirmed_proof.persistent_state_digest)) == 0);
    OtaBootObservation confirmed_terminal = targetObservation(
        confirmed, OtaPlatformImageState::Valid);
    setTargetProtectedState(confirmed, confirmed_terminal);
    RL_CHECK(terminalReceiptRequiresPassedHealth(
        confirmed, confirmed_terminal));

    // Rescue validation follows the states actually reported by ESP-IDF.
    // A VALID rescue never promotes the protected root: it first durably
    // prepares the return to the compatibility source.
    OtaJournalRecord rescue_health = journalRecord(
        OtaJournalPhase::HealthPassed,
        OtaTransactionKind::RescueValidation);
    RL_CHECK_EQ(validateOtaJournalRecord(rescue_health), OtaJournalStatus::Ok);
    OtaBootObservation rescue_observation = targetObservation(
        rescue_health, OtaPlatformImageState::Valid);
    rescue_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(rescueValidationActionIs(
        rescue_health, rescue_observation,
        OtaReconcileAction::PersistRescueReturnPrepared));
    RL_CHECK(exactSourceRoot(rescue_health, rescue_observation));

    OtaJournalRecord return_prepared = rescue_health;
    ++return_prepared.generation;
    return_prepared.phase = OtaJournalPhase::RescueReturnPrepared;
    RL_CHECK_EQ(validateOtaJournalRecord(return_prepared),
                OtaJournalStatus::Ok);

    rescue_observation = targetObservation(
        return_prepared, OtaPlatformImageState::Valid);
    rescue_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(rescueValidationActionIs(
        return_prepared, rescue_observation,
        OtaReconcileAction::ArmSourceReturnLease));
    armSelectionLease(
        return_prepared, rescue_observation,
        OtaSelectionLeasePurpose::ReturnToSource);
    RL_CHECK(rescueValidationActionIs(
        return_prepared, rescue_observation,
        OtaReconcileAction::SelectSourceBoot));

    // esp_ota_set_boot_partition(source) changes the inactive source from
    // VALID to NEW while the rescue remains the running image.
    rescue_observation = targetObservation(
        return_prepared, OtaPlatformImageState::Valid);
    rescue_observation.local_health = OtaLocalHealth::Passed;
    rescue_observation.boot_partition =
        return_prepared.transaction.source_partition;
    rescue_observation.source.state = OtaPlatformImageState::New;
    RL_CHECK(rescueValidationActionIs(
        return_prepared, rescue_observation,
        OtaReconcileAction::RebootIntoSource));

    // After restart IDF reports the source PENDING_VERIFY. Passing offline
    // health authorizes mark-valid; the following fresh VALID observation
    // authorizes only the durable RescueParked terminal.
    rescue_observation = sourceObservation(
        return_prepared, OtaPlatformImageState::Valid);
    rescue_observation.source.state = OtaPlatformImageState::PendingVerify;
    rescue_observation.running_state = OtaPlatformImageState::PendingVerify;
    rescue_observation.running_image = rescue_observation.source;
    RL_CHECK(rescueValidationActionIs(
        return_prepared, rescue_observation,
        OtaReconcileAction::AwaitLocalHealth));
    rescue_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(rescueValidationActionIs(
        return_prepared, rescue_observation,
        OtaReconcileAction::MarkRunningValid));

    rescue_observation = sourceObservation(
        return_prepared, OtaPlatformImageState::Valid);
    rescue_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(rescueValidationActionIs(
        return_prepared, rescue_observation,
        OtaReconcileAction::PersistRescueParked));
    RL_CHECK(exactSourceRoot(return_prepared, rescue_observation));

    OtaJournalRecord rescue_parked = return_prepared;
    ++rescue_parked.generation;
    rescue_parked.phase = OtaJournalPhase::RescueParked;
    RL_CHECK_EQ(validateOtaJournalRecord(rescue_parked), OtaJournalStatus::Ok);
    rescue_observation = sourceObservation(
        rescue_parked, OtaPlatformImageState::Valid);
    rescue_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(rescueValidationActionIs(
        rescue_parked, rescue_observation,
        OtaReconcileAction::ContinueNormalBoot));
    RL_CHECK(terminalReceiptRequiresPassedHealth(
        rescue_parked, rescue_observation));

    // A failed source health check asks IDF to roll back. Once the rescue is
    // freshly observed running/selected and the source is terminal, persist a
    // typed recovery-maintenance terminal instead of pretending it parked.
    rescue_observation = sourceObservation(
        return_prepared, OtaPlatformImageState::Valid);
    rescue_observation.source.state = OtaPlatformImageState::PendingVerify;
    rescue_observation.running_state = OtaPlatformImageState::PendingVerify;
    rescue_observation.running_image = rescue_observation.source;
    rescue_observation.local_health = OtaLocalHealth::Failed;
    RL_CHECK(rescueValidationActionIs(
        return_prepared, rescue_observation,
        OtaReconcileAction::RollbackRunningImage));

    rescue_observation = targetObservation(
        return_prepared, OtaPlatformImageState::Valid);
    rescue_observation.source.state = OtaPlatformImageState::Aborted;
    rescue_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(rescueValidationActionIs(
        return_prepared, rescue_observation,
        OtaReconcileAction::PersistRescueReturnRecoveryMaintenance));
    rescue_observation.journal_quality =
        OtaJournalQuality::RecoveredCorruptPeer;
    RL_CHECK_EQ(reconcileOtaBoot(
                    return_prepared, rescue_observation).action,
                OtaReconcileAction::RepairJournalRedundancy);
    OtaRescueReturnRecoveryProof return_recovery_proof = {};
    RL_CHECK(!makeOtaRescueReturnRecoveryProof(
        return_prepared, rescue_observation, return_recovery_proof));
    rescue_observation.journal_quality = OtaJournalQuality::Clean;
    RL_CHECK(makeOtaRescueReturnRecoveryProof(
        return_prepared, rescue_observation, return_recovery_proof));
    RL_CHECK(return_recovery_proof.valid());

    OtaJournalRecord return_recovery = return_prepared;
    ++return_recovery.generation;
    return_recovery.phase =
        OtaJournalPhase::RescueReturnRecoveryMaintenance;
    RL_CHECK_EQ(validateOtaJournalRecord(return_recovery),
                OtaJournalStatus::Ok);
    rescue_observation = targetObservation(
        return_recovery, OtaPlatformImageState::Valid);
    rescue_observation.source.state = OtaPlatformImageState::Aborted;
    RL_CHECK(rescueValidationActionIs(
        return_recovery, rescue_observation,
        OtaReconcileAction::AwaitLocalHealth));
    rescue_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(rescueValidationActionIs(
        return_recovery, rescue_observation,
        OtaReconcileAction::ContinueRescueMaintenance));
    OtaTerminalReceipt return_recovery_receipt = {};
    RL_CHECK(makeOtaTerminalReceipt(
        return_recovery, rescue_observation, return_recovery_receipt));
    RL_CHECK_EQ(return_recovery_receipt.phase,
                OtaJournalPhase::RescueReturnRecoveryMaintenance);
    RL_CHECK_EQ(return_recovery_receipt.transaction_kind,
                OtaTransactionKind::RescueValidation);
    RL_CHECK(terminalReceiptRequiresPassedHealth(
        return_recovery, rescue_observation));

    // Entering parked-rescue maintenance follows the same real IDF lifecycle:
    // selection makes the rescue NEW, restart makes it PENDING_VERIFY, and
    // offline health plus mark-valid precede the typed maintenance terminal.
    OtaJournalRecord maintenance_boot = journalRecord(
        OtaJournalPhase::BootSelected,
        OtaTransactionKind::EnterParkedRescueForMaintenance);
    // RescueParked generation 7 is acknowledged and consumed into generation
    // 8 NONE; the continuation is then IMAGE_VERIFIED 9, BOOT_SELECTED 10.
    maintenance_boot.generation = rescue_parked.generation + 3U;
    maintenance_boot.transaction.predecessor_receipt.journal_generation =
        rescue_parked.generation;
    memcpy(
        maintenance_boot.transaction.predecessor_receipt.transaction_digest,
        rescue_parked.transaction.transaction_digest,
        sizeof(maintenance_boot.transaction.predecessor_receipt.
                   transaction_digest));
    RL_CHECK_EQ(validateOtaJournalRecord(maintenance_boot),
                OtaJournalStatus::Ok);
    OtaBootObservation maintenance_observation = sourceObservation(
        maintenance_boot, OtaPlatformImageState::Valid);
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_boot, maintenance_observation,
        OtaReconcileAction::ArmSelectionLease));
    armSelectionLease(maintenance_boot, maintenance_observation);
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_boot, maintenance_observation,
        OtaReconcileAction::SelectTargetBoot));

    maintenance_observation = sourceObservation(
        maintenance_boot, OtaPlatformImageState::New);
    maintenance_observation.boot_partition =
        maintenance_boot.transaction.target_partition;
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_boot, maintenance_observation,
        OtaReconcileAction::RebootIntoTarget));

    maintenance_observation = targetObservation(
        maintenance_boot, OtaPlatformImageState::PendingVerify);
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_boot, maintenance_observation,
        OtaReconcileAction::PersistRunningPending));

    OtaJournalRecord maintenance_running = maintenance_boot;
    ++maintenance_running.generation;
    maintenance_running.phase = OtaJournalPhase::RunningPending;
    RL_CHECK_EQ(validateOtaJournalRecord(maintenance_running),
                OtaJournalStatus::Ok);
    maintenance_observation = targetObservation(
        maintenance_running, OtaPlatformImageState::PendingVerify);
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_running, maintenance_observation,
        OtaReconcileAction::AwaitLocalHealth));
    maintenance_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_running, maintenance_observation,
        OtaReconcileAction::PersistHealthPassed));

    OtaJournalRecord maintenance_health = maintenance_running;
    ++maintenance_health.generation;
    maintenance_health.phase = OtaJournalPhase::HealthPassed;
    RL_CHECK_EQ(validateOtaJournalRecord(maintenance_health),
                OtaJournalStatus::Ok);
    maintenance_observation = targetObservation(
        maintenance_health, OtaPlatformImageState::PendingVerify);
    maintenance_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_health, maintenance_observation,
        OtaReconcileAction::MarkRunningValid));
    maintenance_observation = targetObservation(
        maintenance_health, OtaPlatformImageState::Valid);
    maintenance_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_health, maintenance_observation,
        OtaReconcileAction::PersistRescueMaintenance));

    OtaJournalRecord maintenance_terminal = maintenance_health;
    ++maintenance_terminal.generation;
    maintenance_terminal.phase = OtaJournalPhase::RescueMaintenance;
    RL_CHECK_EQ(validateOtaJournalRecord(maintenance_terminal),
                OtaJournalStatus::Ok);
    maintenance_observation = targetObservation(
        maintenance_terminal, OtaPlatformImageState::Valid);
    maintenance_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(maintenanceEntryActionIs(
        maintenance_terminal, maintenance_observation,
        OtaReconcileAction::ContinueRescueMaintenance));
    RL_CHECK(terminalReceiptRequiresPassedHealth(
        maintenance_terminal, maintenance_observation));

    OtaJournalRecord rescue_to_operational = journalRecord(
        OtaJournalPhase::RunningPending,
        OtaTransactionKind::RescueToOperational);
    rescue_to_operational.generation = maintenance_terminal.generation + 4U;
    rescue_to_operational.transaction.predecessor_receipt.journal_generation =
        maintenance_terminal.generation;
    memcpy(
        rescue_to_operational.transaction.predecessor_receipt.
            transaction_digest,
        maintenance_terminal.transaction.transaction_digest,
        sizeof(rescue_to_operational.transaction.predecessor_receipt.
                   transaction_digest));
    RL_CHECK_EQ(validateOtaJournalRecord(rescue_to_operational),
                OtaJournalStatus::Ok);
    OtaBootObservation rescue_rollback_observation = sourceObservation(
        rescue_to_operational, OtaPlatformImageState::Aborted);
    RL_CHECK(exactSourceRoot(
        rescue_to_operational, rescue_rollback_observation));
    RL_CHECK(
        rescue_rollback_observation.protected_state.
            installed_software_version !=
        rescue_to_operational.transaction.source_software_version);
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_to_operational,
                    rescue_rollback_observation).action,
                OtaReconcileAction::PersistRescueRecoveryMaintenance);
    rescue_rollback_observation.journal_quality =
        OtaJournalQuality::RecoveredCorruptPeer;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_to_operational,
                    rescue_rollback_observation).action,
                OtaReconcileAction::RepairJournalRedundancy);
    OtaRollbackProof rescue_rollback_proof = {};
    RL_CHECK(!makeOtaRollbackProof(
        rescue_to_operational, rescue_rollback_observation,
        rescue_rollback_proof));
    rescue_rollback_observation.journal_quality = OtaJournalQuality::Clean;
    RL_CHECK(makeOtaRollbackProof(
        rescue_to_operational, rescue_rollback_observation,
        rescue_rollback_proof));

    OtaJournalRecord rescue_operational_health = rescue_to_operational;
    ++rescue_operational_health.generation;
    rescue_operational_health.phase = OtaJournalPhase::HealthPassed;
    OtaBootObservation rescue_operational_observation = targetObservation(
        rescue_operational_health, OtaPlatformImageState::Valid);
    rescue_operational_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK(exactSourceRoot(
        rescue_operational_health, rescue_operational_observation));
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_operational_health,
                    rescue_operational_observation).action,
                OtaReconcileAction::PersistConfirmed);
    setTargetProtectedState(
        rescue_operational_health, rescue_operational_observation);
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_operational_health,
                    rescue_operational_observation).action,
                OtaReconcileAction::Quarantine);

    OtaJournalRecord rescue_operational_confirmed =
        rescue_operational_health;
    ++rescue_operational_confirmed.generation;
    rescue_operational_confirmed.phase = OtaJournalPhase::Confirmed;
    rescue_operational_observation = targetObservation(
        rescue_operational_confirmed, OtaPlatformImageState::Valid);
    rescue_operational_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_operational_confirmed,
                    rescue_operational_observation).action,
                OtaReconcileAction::ContinueNormalBoot);
    OtaTerminalReceipt frozen_root_receipt = {};
    RL_CHECK(makeOtaTerminalReceipt(
        rescue_operational_confirmed, rescue_operational_observation,
        frozen_root_receipt));
    RL_CHECK_EQ(frozen_root_receipt.persistent_state_generation,
                rescue_operational_confirmed.transaction.
                    persistent_state_generation);
    RL_CHECK(memcmp(
        frozen_root_receipt.persistent_state_digest,
        rescue_operational_confirmed.transaction.persistent_state_digest,
        sizeof(frozen_root_receipt.persistent_state_digest)) == 0);
    RL_CHECK_EQ(
        frozen_root_receipt.persistent_installed_software_version,
        rescue_operational_confirmed.transaction.
            persistent_state_installed_software_version);
    setTargetProtectedState(
        rescue_operational_confirmed, rescue_operational_observation);
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_operational_confirmed,
                    rescue_operational_observation).action,
                OtaReconcileAction::Quarantine);

    OtaJournalRecord rescue_recovery = rescue_to_operational;
    ++rescue_recovery.generation;
    rescue_recovery.phase = OtaJournalPhase::RescueRecoveryMaintenance;
    RL_CHECK_EQ(validateOtaJournalRecord(rescue_recovery),
                OtaJournalStatus::Ok);
    OtaBootObservation rescue_recovery_observation = sourceObservation(
        rescue_recovery, OtaPlatformImageState::Aborted);
    rescue_recovery_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_recovery, rescue_recovery_observation).action,
                OtaReconcileAction::ContinueRescueMaintenance);
    RL_CHECK(terminalReceiptRequiresPassedHealth(
        rescue_recovery, rescue_recovery_observation));

    // Schema 2 binds both image secure versions to one fresh hardware floor.
    OtaJournalRecord unequal_secure_versions = image;
    ++unequal_secure_versions.transaction.target_secure_version;
    RL_CHECK_EQ(validateOtaJournalRecord(unequal_secure_versions),
                OtaJournalStatus::InvalidField);
    observation = sourceObservation(unequal_secure_versions);
    RL_CHECK_EQ(reconcileOtaBoot(
                    unequal_secure_versions, observation).action,
                OtaReconcileAction::Quarantine);

    observation = sourceObservation(image);
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Unknown;
    OtaReconcileDecision negative_decision = reconcileOtaBoot(
        image, observation);
    RL_CHECK_EQ(negative_decision.action, OtaReconcileAction::Quarantine);
    RL_CHECK_EQ(negative_decision.reason,
                OtaReconcileReason::HardwareSecureFloorMismatch);
    observation = sourceObservation(image);
    ++observation.hardware_secure_floor;
    negative_decision = reconcileOtaBoot(image, observation);
    RL_CHECK_EQ(negative_decision.action, OtaReconcileAction::Quarantine);
    RL_CHECK_EQ(negative_decision.reason,
                OtaReconcileReason::HardwareSecureFloorMismatch);

    // Fresh descriptor evidence must exactly retain the transaction's role and
    // capability binding for both the running source and inactive target.
    observation = sourceObservation(image);
    observation.source.capability = imageCapability(
        OtaImageRole::CompatibilityOperational,
        observation.source.image_size);
    observation.running_image.capability = observation.source.capability;
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::Quarantine);
    observation = sourceObservation(image);
    observation.target.capability.product_id[0] ^= 0x01U;
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::Quarantine);

    OtaJournalRecord rescue_role_mismatch = rescue_health;
    rescue_role_mismatch.transaction.target_capability = imageCapability(
        OtaImageRole::V5Operational,
        rescue_role_mismatch.transaction.target_image_size);
    RL_CHECK_EQ(validateOtaJournalRecord(rescue_role_mismatch),
                OtaJournalStatus::InvalidField);
    rescue_observation = targetObservation(
        rescue_health, OtaPlatformImageState::Valid);
    rescue_observation.local_health = OtaLocalHealth::Passed;
    rescue_observation.target.capability = imageCapability(
        OtaImageRole::V5Operational,
        rescue_observation.target.image_size);
    rescue_observation.running_image.capability =
        rescue_observation.target.capability;
    negative_decision = reconcileOtaBoot(rescue_health, rescue_observation);
    RL_CHECK_EQ(negative_decision.action, OtaReconcileAction::Quarantine);
    RL_CHECK(negative_decision.action !=
             OtaReconcileAction::ApplyTargetPersistentState);

    rescue_observation = targetObservation(
        rescue_health, OtaPlatformImageState::Valid);
    rescue_observation.local_health = OtaLocalHealth::Passed;
    setTargetProtectedState(rescue_health, rescue_observation);
    negative_decision = reconcileOtaBoot(rescue_health, rescue_observation);
    RL_CHECK_EQ(negative_decision.action, OtaReconcileAction::Quarantine);
    RL_CHECK(negative_decision.action !=
             OtaReconcileAction::ApplyTargetPersistentState);
    rescue_observation = targetObservation(
        rescue_health, OtaPlatformImageState::Valid);
    rescue_observation.local_health = OtaLocalHealth::Passed;
    rescue_observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Unknown;
    negative_decision = reconcileOtaBoot(rescue_health, rescue_observation);
    RL_CHECK_EQ(negative_decision.action, OtaReconcileAction::Quarantine);
    RL_CHECK_EQ(negative_decision.reason,
                OtaReconcileReason::HardwareSecureFloorMismatch);

    maintenance_observation = targetObservation(
        maintenance_health, OtaPlatformImageState::Valid);
    maintenance_observation.local_health = OtaLocalHealth::Passed;
    setTargetProtectedState(maintenance_health, maintenance_observation);
    negative_decision = reconcileOtaBoot(
        maintenance_health, maintenance_observation);
    RL_CHECK_EQ(negative_decision.action, OtaReconcileAction::Quarantine);
    RL_CHECK(negative_decision.action !=
             OtaReconcileAction::ApplyTargetPersistentState);
    maintenance_observation = targetObservation(
        maintenance_health, OtaPlatformImageState::Valid);
    maintenance_observation.local_health = OtaLocalHealth::Passed;
    ++maintenance_observation.hardware_secure_floor;
    negative_decision = reconcileOtaBoot(
        maintenance_health, maintenance_observation);
    RL_CHECK_EQ(negative_decision.action, OtaReconcileAction::Quarantine);
    RL_CHECK_EQ(negative_decision.reason,
                OtaReconcileReason::HardwareSecureFloorMismatch);
    maintenance_observation = targetObservation(
        maintenance_health, OtaPlatformImageState::Valid);
    maintenance_observation.local_health = OtaLocalHealth::Passed;
    maintenance_observation.target.capability = imageCapability(
        OtaImageRole::V5Operational,
        maintenance_observation.target.image_size);
    maintenance_observation.running_image.capability =
        maintenance_observation.target.capability;
    negative_decision = reconcileOtaBoot(
        maintenance_health, maintenance_observation);
    RL_CHECK_EQ(negative_decision.action, OtaReconcileAction::Quarantine);
    RL_CHECK(negative_decision.action !=
             OtaReconcileAction::ApplyTargetPersistentState);

    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    observation.local_health = OtaLocalHealth::Passed;
    observation.target.image_digest[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::RollbackRunningImage);
    const OtaImageEvidenceStatus evidence_failures[] = {
        OtaImageEvidenceStatus::Unavailable,
        OtaImageEvidenceStatus::ReadFailure,
        OtaImageEvidenceStatus::HashFailure,
        OtaImageEvidenceStatus::InvalidMetadata,
    };
    for (OtaImageEvidenceStatus failure : evidence_failures) {
        observation = targetObservation(
            health, OtaPlatformImageState::PendingVerify);
        observation.local_health = OtaLocalHealth::Passed;
        observation.target.evidence_status = failure;
        RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                    OtaReconcileAction::RollbackRunningImage);
        observation = targetObservation(
            health, OtaPlatformImageState::Valid);
        observation.local_health = OtaLocalHealth::Passed;
        observation.target.evidence_status = failure;
        RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                    OtaReconcileAction::Quarantine);
    }
    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    observation.source.image_digest[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);
    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    observation.protected_state.active_digest[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);
    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    observation.canonical_ota1.address += UINT32_C(0x1000);
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);
    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    observation.status = OtaObservationStatus::Incomplete;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);
    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    ++observation.target.image_size;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::RollbackRunningImage);
    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    ++observation.target.software_version;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::RollbackRunningImage);
    observation = targetObservation(health,
                                    OtaPlatformImageState::PendingVerify);
    ++observation.target.secure_version;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::RollbackRunningImage);
    observation = targetObservation(health, OtaPlatformImageState::Valid);
    observation.target.image_digest[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);
    observation = targetObservation(health, OtaPlatformImageState::Valid);
    observation.local_health = OtaLocalHealth::Passed;
    observation.protected_state.active_digest[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);
    observation.status = OtaObservationStatus::PlatformFailure;
    observation.running_state = OtaPlatformImageState::PendingVerify;
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);

    observation = targetObservation(health, OtaPlatformImageState::Valid);
    observation.local_health = static_cast<OtaLocalHealth>(0xFFU);
    RL_CHECK_EQ(reconcileOtaBoot(health, observation).action,
                OtaReconcileAction::Quarantine);
    observation = sourceObservation(image);
    observation.target.state =
        static_cast<OtaPlatformImageState>(0xFFU);
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::Quarantine);
    observation = sourceObservation(image);
    observation.protected_state.board_id[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::Quarantine);
    observation = sourceObservation(image);
    observation.protected_state.ota_pending_software_version = 11;
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::Quarantine);
    observation = sourceObservation(image);
    observation.protected_state.ota_pending_partition = OtaImageSlot::Ota1;
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::Quarantine);
    observation = sourceObservation(image);
    observation.source.state = OtaPlatformImageState::Invalid;
    observation.running_state = OtaPlatformImageState::Invalid;
    observation.running_image.state = OtaPlatformImageState::Invalid;
    RL_CHECK_EQ(reconcileOtaBoot(image, observation).action,
                OtaReconcileAction::Quarantine);
    OtaJournalRecord invalid_journal = image;
    invalid_journal.transaction.flags = kOtaJournalFlagLegacyImported;
    observation = sourceObservation(image);
    RL_CHECK_EQ(reconcileOtaBoot(invalid_journal, observation).action,
                OtaReconcileAction::Quarantine);
    invalid_journal = image;
    invalid_journal.generation = 0;
    RL_CHECK_EQ(validateOtaJournalRecord(invalid_journal),
                OtaJournalStatus::InvalidField);
    RL_CHECK_EQ(reconcileOtaBoot(invalid_journal, observation).action,
                OtaReconcileAction::Quarantine);

    // Append-only phase 11 is pre-image-verification write intent, not a
    // post-selection phase. Reboot always re-enters authenticated maintenance;
    // it never promotes the target or authorizes rollback/boot selection.
    OtaJournalRecord target_write_intent = journalRecord(
        OtaJournalPhase::TargetWriteIntent,
        OtaTransactionKind::RescueToOperational);
    target_write_intent.generation =
        target_write_intent.transaction.predecessor_receipt.
            journal_generation + 1U;
    RL_CHECK_EQ(validateOtaJournalRecord(target_write_intent),
                OtaJournalStatus::Ok);
    OtaBootObservation intent_observation = sourceObservation(
        target_write_intent, OtaPlatformImageState::Undefined);
    intent_observation.local_health = OtaLocalHealth::Passed;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::Quarantine);

    const auto disposable_intent_observation = [&] (
        OtaPlatformImageState state,
        OtaLocalHealth health_value
    ) {
        OtaBootObservation result = sourceObservation(
            target_write_intent, OtaPlatformImageState::Undefined);
        result.local_health = health_value;
        result.target = {};
        result.target.evidence_status = OtaImageEvidenceStatus::Unavailable;
        result.target.partition =
            target_write_intent.transaction.target_partition;
        result.target.state = state;
        return result;
    };

    // Explicit canonical absence/partial evidence has a deliberately empty
    // image identity. It is retryable; generic I/O/hash/metadata failures and
    // non-empty mismatched identities are not.
    intent_observation = disposable_intent_observation(
        OtaPlatformImageState::Undefined, OtaLocalHealth::Passed);
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::ContinueRescueMaintenance);
    intent_observation.target.state = OtaPlatformImageState::Invalid;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::ContinueRescueMaintenance);
    intent_observation.target.state = OtaPlatformImageState::Aborted;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::ContinueRescueMaintenance);

    intent_observation.target.state = OtaPlatformImageState::Valid;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::ContinueRescueMaintenance);
    intent_observation.target.state = OtaPlatformImageState::Undefined;
    intent_observation.target.evidence_status =
        OtaImageEvidenceStatus::ReadFailure;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::Quarantine);
    intent_observation.target.evidence_status =
        OtaImageEvidenceStatus::HashFailure;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::Quarantine);
    intent_observation.target.evidence_status =
        OtaImageEvidenceStatus::Unavailable;
    intent_observation.target.image_digest[0] = 1;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::Quarantine);

    intent_observation = disposable_intent_observation(
        OtaPlatformImageState::Undefined, OtaLocalHealth::Passed);
    intent_observation.boot_partition =
        target_write_intent.transaction.target_partition;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::Quarantine);
    intent_observation = disposable_intent_observation(
        OtaPlatformImageState::Undefined, OtaLocalHealth::Passed);
    armSelectionLease(target_write_intent, intent_observation);
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::Quarantine);
    intent_observation = disposable_intent_observation(
        OtaPlatformImageState::Undefined, OtaLocalHealth::Pending);
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::AwaitLocalHealth);
    intent_observation.local_health = OtaLocalHealth::Passed;
    intent_observation.journal_quality =
        OtaJournalQuality::RecoveredCorruptPeer;
    RL_CHECK_EQ(reconcileOtaBoot(
                    target_write_intent, intent_observation).action,
                OtaReconcileAction::RepairJournalRedundancy);

    OtaJournalRecord recovery_with_partial = journalRecord(
        OtaJournalPhase::RescueRecoveryMaintenance,
        OtaTransactionKind::RescueToOperational);
    OtaBootObservation recovery_partial_observation = sourceObservation(
        recovery_with_partial, OtaPlatformImageState::Aborted);
    recovery_partial_observation.local_health = OtaLocalHealth::Passed;
    recovery_partial_observation.target = {};
    recovery_partial_observation.target.evidence_status =
        OtaImageEvidenceStatus::Unavailable;
    recovery_partial_observation.target.partition =
        recovery_with_partial.transaction.target_partition;
    recovery_partial_observation.target.state =
        OtaPlatformImageState::Aborted;
    RL_CHECK_EQ(reconcileOtaBoot(
                    recovery_with_partial,
                    recovery_partial_observation).action,
                OtaReconcileAction::ContinueRescueMaintenance);
    recovery_partial_observation.target.state =
        OtaPlatformImageState::Valid;
    RL_CHECK_EQ(reconcileOtaBoot(
                    recovery_with_partial,
                    recovery_partial_observation).action,
                OtaReconcileAction::Quarantine);
    recovery_partial_observation.target.state =
        OtaPlatformImageState::Undefined;
    RL_CHECK_EQ(reconcileOtaBoot(
                    recovery_with_partial,
                    recovery_partial_observation).action,
                OtaReconcileAction::Quarantine);

    // Append-only phase 12 is the Role-1 rescue-validation pre-write intent.
    // It accepts only identity-zeroed DisposablePreWriteTarget evidence for
    // the inactive slot and can only continue authenticated offset-zero
    // rewriting.  No platform state in this phase can select or promote it.
    OtaJournalRecord rescue_validation_intent = journalRecord(
        OtaJournalPhase::RescueValidationTargetWriteIntent,
        OtaTransactionKind::RescueValidation);
    RL_CHECK_EQ(validateOtaJournalRecord(rescue_validation_intent),
                OtaJournalStatus::Ok);
    const auto disposable_validation_observation = [&] (
        OtaPlatformImageState state
    ) {
        OtaBootObservation result = sourceObservation(
            rescue_validation_intent, OtaPlatformImageState::Undefined);
        result.local_health = OtaLocalHealth::Passed;
        result.target = {};
        result.target.evidence_status = OtaImageEvidenceStatus::Unavailable;
        result.target.partition =
            rescue_validation_intent.transaction.target_partition;
        result.target.state = state;
        return result;
    };
    for (OtaPlatformImageState disposable_state : {
             OtaPlatformImageState::Valid,
             OtaPlatformImageState::Undefined,
             OtaPlatformImageState::Invalid,
             OtaPlatformImageState::Aborted}) {
        OtaBootObservation validation_observation =
            disposable_validation_observation(disposable_state);
        RL_CHECK_EQ(reconcileOtaBoot(
                        rescue_validation_intent,
                        validation_observation).action,
                    OtaReconcileAction::ContinueRescueValidationWrite);
    }
    OtaBootObservation pending_validation_observation =
        disposable_validation_observation(OtaPlatformImageState::Invalid);
    pending_validation_observation.local_health = OtaLocalHealth::Pending;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    pending_validation_observation).action,
                OtaReconcileAction::AwaitLocalHealth);
    OtaBootObservation failed_validation_observation =
        disposable_validation_observation(OtaPlatformImageState::Invalid);
    failed_validation_observation.local_health = OtaLocalHealth::Failed;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    failed_validation_observation).action,
                OtaReconcileAction::Quarantine);

    // A journal that drifts after the exact physical observation cannot be
    // relabeled as a normal/confirmed terminal.  It has no mutation action and
    // fails closed before the private Role-1 writer is authorized.
    OtaJournalRecord drifted_validation_intent = rescue_validation_intent;
    drifted_validation_intent.transaction.kind =
        OtaTransactionKind::OperationalUpdate;
    const OtaReconcileDecision drifted_validation = reconcileOtaBoot(
        drifted_validation_intent,
        disposable_validation_observation(OtaPlatformImageState::Invalid));
    RL_CHECK_EQ(drifted_validation.action, OtaReconcileAction::Quarantine);
    RL_CHECK(drifted_validation.action !=
             OtaReconcileAction::ContinueNormalBoot);
    RL_CHECK(drifted_validation.action !=
             OtaReconcileAction::PersistConfirmed);
    RL_CHECK(drifted_validation.action !=
             OtaReconcileAction::SelectTargetBoot);
    for (OtaPlatformImageState forbidden_state : {
             OtaPlatformImageState::Unknown,
             OtaPlatformImageState::New,
             OtaPlatformImageState::PendingVerify}) {
        OtaBootObservation validation_observation =
            disposable_validation_observation(forbidden_state);
        RL_CHECK_EQ(reconcileOtaBoot(
                        rescue_validation_intent,
                        validation_observation).action,
                    OtaReconcileAction::Quarantine);
    }
    OtaBootObservation validation_observation =
        disposable_validation_observation(OtaPlatformImageState::Invalid);
    validation_observation.target.evidence_status =
        OtaImageEvidenceStatus::ReadFailure;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    validation_observation).action,
                OtaReconcileAction::Quarantine);
    validation_observation = disposable_validation_observation(
        OtaPlatformImageState::Invalid);
    validation_observation.source.state = OtaPlatformImageState::Invalid;
    validation_observation.running_state = OtaPlatformImageState::Invalid;
    validation_observation.running_image.state =
        OtaPlatformImageState::Invalid;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    validation_observation).action,
                OtaReconcileAction::Quarantine);
    validation_observation = disposable_validation_observation(
        OtaPlatformImageState::Invalid);
    validation_observation.protected_state.active_digest[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    validation_observation).action,
                OtaReconcileAction::Quarantine);
    validation_observation = disposable_validation_observation(
        OtaPlatformImageState::Invalid);
    validation_observation.protected_state.board_id[0] ^= 1U;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    validation_observation).action,
                OtaReconcileAction::Quarantine);
    validation_observation = disposable_validation_observation(
        OtaPlatformImageState::Invalid);
    validation_observation.running_partition =
        rescue_validation_intent.transaction.target_partition;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    validation_observation).action,
                OtaReconcileAction::Quarantine);
    validation_observation = disposable_validation_observation(
        OtaPlatformImageState::Invalid);
    validation_observation.boot_partition =
        rescue_validation_intent.transaction.target_partition;
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    validation_observation).action,
                OtaReconcileAction::Quarantine);
    validation_observation = disposable_validation_observation(
        OtaPlatformImageState::Invalid);
    armSelectionLease(rescue_validation_intent, validation_observation);
    RL_CHECK_EQ(reconcileOtaBoot(
                    rescue_validation_intent,
                    validation_observation).action,
                OtaReconcileAction::Quarantine);
    return true;
}

bool testOtaLegacySchemaHardwareFloorEvidence() {
    OtaJournalRecord encoded_record = journalRecord(
        OtaJournalPhase::BootSelected);
    encoded_record.schema_version = kOtaJournalLegacySchemaVersion;
    encoded_record.generation = 41;
    uint8_t encoded[kOtaJournalEncodedBytes] = {};
    size_t encoded_length = 0;
    RL_CHECK_EQ(encodeOtaJournal(
                    encoded_record, encoded, sizeof(encoded),
                    encoded_length),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(encoded_length, kOtaJournalLegacyEncodedBytes);

    OtaJournalRecord legacy = {};
    RL_CHECK_EQ(decodeOtaJournal(encoded, encoded_length, legacy),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(legacy.schema_version, kOtaJournalLegacySchemaVersion);
    RL_CHECK_EQ(legacy.transaction.source_secure_version, 0U);
    RL_CHECK_EQ(legacy.transaction.source_minimum_secure_version, 3U);
    RL_CHECK_EQ(legacy.transaction.target_secure_version, 4U);

    const auto source_rollback_observation = [](
        const OtaJournalRecord &record,
        OtaHardwareSecureFloorStatus status,
        uint32_t floor
    ) {
        OtaBootObservation observation = sourceObservation(
            record, OtaPlatformImageState::Aborted);
        observation.source.capability = imageCapability(
            OtaImageRole::CompatibilityOperational,
            record.transaction.source_image_size);
        observation.target.capability = imageCapability(
            OtaImageRole::CompatibilityOperational,
            record.transaction.target_image_size);
        observation.source.secure_version = floor;
        observation.running_image = observation.source;
        observation.hardware_secure_floor_status = status;
        observation.hardware_secure_floor = floor;
        return observation;
    };
    const OtaHardwareSecureFloorStatus bad_statuses[] = {
        OtaHardwareSecureFloorStatus::Unknown,
        OtaHardwareSecureFloorStatus::ReadFailure,
    };
    for (OtaHardwareSecureFloorStatus status : bad_statuses) {
        OtaBootObservation observation = source_rollback_observation(
            legacy, status, 4);
        RL_CHECK_EQ(reconcileOtaBoot(legacy, observation).action,
                    OtaReconcileAction::Quarantine);
        OtaRollbackProof proof;
        RL_CHECK(!makeOtaRollbackProof(legacy, observation, proof));
    }
    const uint32_t rejected_source_floors[] = {0, 2};
    for (uint32_t floor : rejected_source_floors) {
        OtaBootObservation observation = source_rollback_observation(
            legacy, OtaHardwareSecureFloorStatus::Complete, floor);
        RL_CHECK_EQ(reconcileOtaBoot(legacy, observation).action,
                    OtaReconcileAction::Quarantine);
        OtaRollbackProof proof;
        RL_CHECK(!makeOtaRollbackProof(legacy, observation, proof));
    }
    const uint32_t accepted_source_floors[] = {3, 4, 5};
    for (uint32_t floor : accepted_source_floors) {
        OtaBootObservation observation = source_rollback_observation(
            legacy, OtaHardwareSecureFloorStatus::Complete, floor);
        RL_CHECK_EQ(reconcileOtaBoot(legacy, observation).action,
                    OtaReconcileAction::ResetAfterObservedRollback);
        OtaRollbackProof proof;
        RL_CHECK(makeOtaRollbackProof(legacy, observation, proof));
        RL_CHECK(proof.valid());
    }

    encoded_record.phase = OtaJournalPhase::Confirmed;
    encoded_record.generation = 44;
    RL_CHECK_EQ(encodeOtaJournal(
                    encoded_record, encoded, sizeof(encoded),
                    encoded_length),
                OtaJournalStatus::Ok);
    RL_CHECK_EQ(decodeOtaJournal(encoded, encoded_length, legacy),
                OtaJournalStatus::Ok);
    const auto target_observation = [](
        const OtaJournalRecord &record,
        OtaHardwareSecureFloorStatus status,
        uint32_t floor
    ) {
        OtaBootObservation observation = targetObservation(
            record, OtaPlatformImageState::Valid);
        observation.source.capability = imageCapability(
            OtaImageRole::CompatibilityOperational,
            record.transaction.source_image_size);
        observation.target.capability = imageCapability(
            OtaImageRole::CompatibilityOperational,
            record.transaction.target_image_size);
        observation.source.secure_version =
            record.transaction.source_minimum_secure_version;
        observation.target.secure_version = floor;
        observation.running_image = observation.target;
        observation.hardware_secure_floor_status = status;
        observation.hardware_secure_floor = floor;
        observation.local_health = OtaLocalHealth::Passed;
        setTargetProtectedState(record, observation);
        return observation;
    };
    for (OtaHardwareSecureFloorStatus status : bad_statuses) {
        OtaBootObservation observation = target_observation(
            legacy, status, 4);
        RL_CHECK_EQ(reconcileOtaBoot(legacy, observation).action,
                    OtaReconcileAction::Quarantine);
        OtaConfirmedResetProof proof = {};
        RL_CHECK(!makeOtaConfirmedResetProof(legacy, observation, proof));
    }
    const uint32_t rejected_target_floors[] = {0, 3, 5};
    for (uint32_t floor : rejected_target_floors) {
        OtaBootObservation observation = target_observation(
            legacy, OtaHardwareSecureFloorStatus::Complete, floor);
        RL_CHECK_EQ(reconcileOtaBoot(legacy, observation).action,
                    OtaReconcileAction::Quarantine);
        OtaConfirmedResetProof proof = {};
        RL_CHECK(!makeOtaConfirmedResetProof(legacy, observation, proof));
    }
    OtaBootObservation exact = target_observation(
        legacy, OtaHardwareSecureFloorStatus::Complete, 4);
    RL_CHECK_EQ(reconcileOtaBoot(legacy, exact).action,
                OtaReconcileAction::ContinueNormalBoot);
    OtaConfirmedResetProof exact_proof = {};
    RL_CHECK(makeOtaConfirmedResetProof(legacy, exact, exact_proof));
    return true;
}

bool testOtaReconciliationExhaustiveSafety() {
    const OtaJournalPhase phases[] = {
        OtaJournalPhase::None,
        OtaJournalPhase::ImageVerified,
        OtaJournalPhase::BootSelected,
        OtaJournalPhase::RunningPending,
        OtaJournalPhase::HealthPassed,
        OtaJournalPhase::Confirmed,
    };
    const Role roles[] = {Role::Source, Role::Target, Role::Other};
    const OtaPlatformImageState states[] = {
        OtaPlatformImageState::Unknown,
        OtaPlatformImageState::New,
        OtaPlatformImageState::PendingVerify,
        OtaPlatformImageState::Valid,
        OtaPlatformImageState::Invalid,
        OtaPlatformImageState::Aborted,
        OtaPlatformImageState::Undefined,
    };
    const OtaLocalHealth health_values[] = {
        OtaLocalHealth::Pending,
        OtaLocalHealth::Passed,
        OtaLocalHealth::Failed,
    };
    const RootRelation root_relations[] = {
        RootRelation::Source,
        RootRelation::Target,
        RootRelation::Mismatch,
        RootRelation::Failure,
    };
    const OtaJournalQuality journal_qualities[] = {
        OtaJournalQuality::Clean,
        OtaJournalQuality::RecoveredCorruptPeer,
    };
    const bool lease_states[] = {false, true};

    size_t decisions = 0;
    for (OtaJournalPhase phase : phases) {
        const OtaJournalRecord record = journalRecord(phase);
        for (Role running_role : roles) {
            for (Role boot_role : roles) {
                for (OtaPlatformImageState state : states) {
                    for (OtaLocalHealth local_health : health_values) {
                        for (RootRelation root_relation : root_relations) {
                            for (OtaJournalQuality journal_quality :
                                 journal_qualities) {
                            for (bool lease_armed : lease_states) {
                            const OtaJournalRecord base = journalRecord(
                                OtaJournalPhase::ImageVerified);
                            OtaBootObservation observation = sourceObservation(
                                base, state);
                            observation.running_partition = rolePartition(
                                running_role, base);
                            observation.boot_partition = rolePartition(
                                boot_role, base);
                            observation.running_state = state;
                            observation.local_health = local_health;
                            observation.journal_quality = journal_quality;
                            if (lease_armed) {
                                armSelectionLease(record, observation);
                            }
                            setRootRelation(root_relation, base, observation);
                            if (running_role == Role::Source) {
                                observation.source.state = state;
                                observation.running_image = observation.source;
                            } else if (running_role == Role::Target) {
                                observation.target.state = state;
                                observation.running_image = observation.target;
                            } else {
                                uint8_t other_digest[32] = {};
                                fillBytes(other_digest, sizeof(other_digest),
                                          0xA1U);
                                observation.running_image = observedImage(
                                    otherPartition(), UINT32_C(0x080000),
                                    other_digest, 10, 4, state,
                                    imageCapability(
                                        OtaImageRole::V5Operational,
                                        UINT32_C(0x080000)));
                            }
                            const OtaReconcileDecision actual =
                                reconcileOtaBoot(record, observation);
                            const OtaPlatformImageState oracle_source_state =
                                running_role == Role::Source
                                    ? state
                                    : OtaPlatformImageState::Valid;
                            const OtaReconcileDecision expected =
                                exhaustiveOracle(
                                    OtaTransactionKind::OperationalUpdate,
                                    phase, running_role, boot_role,
                                    oracle_source_state, state, local_health,
                                    root_relation,
                                    journal_quality, lease_armed,
                                    OtaSelectionLeasePurpose::SelectTarget);
                            if (!decisionEquals(actual, expected)) {
                                std::fprintf(
                                    stderr,
                                    "ordinary oracle mismatch: kind=%u "
                                    "phase=%u run=%u boot=%u state=%u "
                                    "health=%u root=%u quality=%u lease=%u "
                                    "actual=(%u,%u) expected=(%u,%u)\n",
                                    static_cast<unsigned>(
                                        OtaTransactionKind::OperationalUpdate),
                                    static_cast<unsigned>(phase),
                                    static_cast<unsigned>(running_role),
                                    static_cast<unsigned>(boot_role),
                                    static_cast<unsigned>(state),
                                    static_cast<unsigned>(local_health),
                                    static_cast<unsigned>(root_relation),
                                    static_cast<unsigned>(journal_quality),
                                    lease_armed ? 1U : 0U,
                                    static_cast<unsigned>(actual.action),
                                    static_cast<unsigned>(actual.reason),
                                    static_cast<unsigned>(expected.action),
                                    static_cast<unsigned>(expected.reason));
                            }
                            RL_CHECK(decisionEquals(actual, expected));
                            RL_CHECK(actionSafetyHolds(
                                record, observation, actual.action));
                            ++decisions;
                            }
                            }
                        }
                    }
                }
            }
        }
    }
    RL_CHECK_EQ(decisions, 18144U);

    struct SpecialPhaseCase {
        OtaTransactionKind kind;
        OtaJournalPhase phase;
    };
    const SpecialPhaseCase special_phase_cases[] = {
        {OtaTransactionKind::CompatibilityUpdate,
         OtaJournalPhase::ImageVerified},
        {OtaTransactionKind::CompatibilityUpdate,
         OtaJournalPhase::BootSelected},
        {OtaTransactionKind::CompatibilityUpdate,
         OtaJournalPhase::RunningPending},
        {OtaTransactionKind::CompatibilityUpdate,
         OtaJournalPhase::HealthPassed},
        {OtaTransactionKind::CompatibilityUpdate,
         OtaJournalPhase::Confirmed},
        {OtaTransactionKind::RescueValidation,
         OtaJournalPhase::ImageVerified},
        {OtaTransactionKind::RescueValidation,
         OtaJournalPhase::BootSelected},
        {OtaTransactionKind::RescueValidation,
         OtaJournalPhase::RunningPending},
        {OtaTransactionKind::RescueValidation,
         OtaJournalPhase::HealthPassed},
        {OtaTransactionKind::RescueValidation,
         OtaJournalPhase::RescueReturnPrepared},
        {OtaTransactionKind::RescueValidation,
         OtaJournalPhase::RescueParked},
        {OtaTransactionKind::RescueValidation,
         OtaJournalPhase::RescueReturnRecoveryMaintenance},
        {OtaTransactionKind::EnterParkedRescueForMaintenance,
         OtaJournalPhase::ImageVerified},
        {OtaTransactionKind::EnterParkedRescueForMaintenance,
         OtaJournalPhase::BootSelected},
        {OtaTransactionKind::EnterParkedRescueForMaintenance,
         OtaJournalPhase::RunningPending},
        {OtaTransactionKind::EnterParkedRescueForMaintenance,
         OtaJournalPhase::HealthPassed},
        {OtaTransactionKind::EnterParkedRescueForMaintenance,
         OtaJournalPhase::RescueMaintenance},
        {OtaTransactionKind::RescueToOperational,
         OtaJournalPhase::ImageVerified},
        {OtaTransactionKind::RescueToOperational,
         OtaJournalPhase::BootSelected},
        {OtaTransactionKind::RescueToOperational,
         OtaJournalPhase::RunningPending},
        {OtaTransactionKind::RescueToOperational,
         OtaJournalPhase::HealthPassed},
        {OtaTransactionKind::RescueToOperational,
         OtaJournalPhase::Confirmed},
        {OtaTransactionKind::RescueToOperational,
         OtaJournalPhase::RescueRecoveryMaintenance},
    };
    size_t special_action_counts[
        static_cast<size_t>(OtaReconcileAction::Quarantine) + 1U] = {};
    size_t source_return_mark_valid_count = 0;
    size_t preserving_kind_apply_target_count = 0;
    size_t special_decisions = 0;
    for (const SpecialPhaseCase &phase_case : special_phase_cases) {
        const OtaJournalRecord record = journalRecord(
            phase_case.phase, phase_case.kind);
        for (Role running_role : roles) {
            for (Role boot_role : roles) {
                for (OtaPlatformImageState source_state : states) {
                    for (OtaPlatformImageState target_state : states) {
                        for (OtaLocalHealth local_health : health_values) {
                            for (RootRelation root_relation : root_relations) {
                                for (OtaJournalQuality journal_quality :
                                     journal_qualities) {
                                    for (bool lease_armed : lease_states) {
                                        OtaBootObservation observation =
                                            sourceObservation(
                                                record, target_state);
                                        observation.source.state = source_state;
                                        observation.target.state = target_state;
                                        observation.running_partition =
                                            rolePartition(running_role, record);
                                        observation.boot_partition =
                                            rolePartition(boot_role, record);
                                        observation.local_health = local_health;
                                        observation.journal_quality =
                                            journal_quality;
                                        if (lease_armed) {
                                            armSelectionLease(
                                                record, observation,
                                                phase_case.phase ==
                                                        OtaJournalPhase::
                                                            RescueReturnPrepared
                                                    ? OtaSelectionLeasePurpose::
                                                        ReturnToSource
                                                    : OtaSelectionLeasePurpose::
                                                        SelectTarget);
                                        }
                                        setRootRelation(
                                            root_relation, record, observation);
                                        if (running_role == Role::Source) {
                                            observation.running_state =
                                                source_state;
                                            observation.running_image =
                                                observation.source;
                                        } else if (running_role ==
                                                   Role::Target) {
                                            observation.running_state =
                                                target_state;
                                            observation.running_image =
                                                observation.target;
                                        } else {
                                            uint8_t other_digest[32] = {};
                                            fillBytes(
                                                other_digest,
                                                sizeof(other_digest), 0xB1U);
                                            observation.running_state =
                                                target_state;
                                            observation.running_image =
                                                observedImage(
                                                    otherPartition(),
                                                    UINT32_C(0x080000),
                                                    other_digest, 10, 4,
                                                    target_state,
                                                    imageCapability(
                                                        OtaImageRole::
                                                            V5Operational,
                                                        UINT32_C(0x080000)));
                                        }
                                        const OtaReconcileDecision actual =
                                            reconcileOtaBoot(
                                                record, observation);
                                        const OtaSelectionLeasePurpose
                                            expected_lease_purpose =
                                                phase_case.phase ==
                                                        OtaJournalPhase::
                                                            RescueReturnPrepared
                                                    ? OtaSelectionLeasePurpose::
                                                        ReturnToSource
                                                    : OtaSelectionLeasePurpose::
                                                        SelectTarget;
                                        const OtaReconcileDecision expected =
                                            exhaustiveOracle(
                                                phase_case.kind,
                                                phase_case.phase,
                                                running_role, boot_role,
                                                source_state, target_state,
                                                local_health, root_relation,
                                                journal_quality, lease_armed,
                                                expected_lease_purpose);
                                        if (!decisionEquals(actual, expected)) {
                                            std::fprintf(
                                                stderr,
                                                "special oracle mismatch: "
                                                "kind=%u phase=%u run=%u "
                                                "boot=%u source=%u target=%u "
                                                "health=%u root=%u quality=%u "
                                                "lease=%u actual=(%u,%u) "
                                                "expected=(%u,%u)\n",
                                                static_cast<unsigned>(
                                                    phase_case.kind),
                                                static_cast<unsigned>(
                                                    phase_case.phase),
                                                static_cast<unsigned>(
                                                    running_role),
                                                static_cast<unsigned>(
                                                    boot_role),
                                                static_cast<unsigned>(
                                                    source_state),
                                                static_cast<unsigned>(
                                                    target_state),
                                                static_cast<unsigned>(
                                                    local_health),
                                                static_cast<unsigned>(
                                                    root_relation),
                                                static_cast<unsigned>(
                                                    journal_quality),
                                                lease_armed ? 1U : 0U,
                                                static_cast<unsigned>(
                                                    actual.action),
                                                static_cast<unsigned>(
                                                    actual.reason),
                                                static_cast<unsigned>(
                                                    expected.action),
                                                static_cast<unsigned>(
                                                    expected.reason));
                                        }
                                        RL_CHECK(decisionEquals(
                                            actual, expected));
                                        RL_CHECK(actionSafetyHolds(
                                            record, observation,
                                            actual.action));
                                        ++special_action_counts[
                                            static_cast<size_t>(
                                                actual.action)];
                                        if (actual.action ==
                                                OtaReconcileAction::
                                                    MarkRunningValid &&
                                            phase_case.kind ==
                                                OtaTransactionKind::
                                                    RescueValidation &&
                                            phase_case.phase ==
                                                OtaJournalPhase::
                                                    RescueReturnPrepared &&
                                            running_role == Role::Source) {
                                            ++source_return_mark_valid_count;
                                        }
                                        if (actual.action ==
                                                OtaReconcileAction::
                                                    ApplyTargetPersistentState &&
                                            (phase_case.kind ==
                                                 OtaTransactionKind::
                                                     RescueValidation ||
                                             phase_case.kind ==
                                                 OtaTransactionKind::
                                                     EnterParkedRescueForMaintenance ||
                                             phase_case.kind ==
                                                 OtaTransactionKind::
                                                     RescueToOperational)) {
                                            ++preserving_kind_apply_target_count;
                                        }
                                        ++special_decisions;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    RL_CHECK_EQ(special_decisions, 486864U);
    const OtaReconcileAction required_special_actions[] = {
        OtaReconcileAction::PersistRescueReturnPrepared,
        OtaReconcileAction::ArmSourceReturnLease,
        OtaReconcileAction::SelectSourceBoot,
        OtaReconcileAction::RebootIntoSource,
        OtaReconcileAction::PersistRescueParked,
        OtaReconcileAction::PersistRescueMaintenance,
        OtaReconcileAction::PersistRescueRecoveryMaintenance,
        OtaReconcileAction::PersistRescueReturnRecoveryMaintenance,
        OtaReconcileAction::ContinueRescueMaintenance,
    };
    for (OtaReconcileAction action : required_special_actions) {
        RL_CHECK(special_action_counts[static_cast<size_t>(action)] > 0U);
    }
    RL_CHECK(source_return_mark_valid_count > 0U);
    RL_CHECK_EQ(preserving_kind_apply_target_count, 0U);
    return true;
}

#if defined(RANGELINK_OTA_RECONCILIATION_STANDALONE)
int main() {
    if (!testOtaReconciliationTable()) return 1;
    if (!testOtaLegacySchemaHardwareFloorEvidence()) return 1;
    if (!testOtaReconciliationExhaustiveSafety()) return 1;
    return 0;
}
#endif
