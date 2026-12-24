#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rangelink_production/platform_v5_operational_boot.h"

using namespace rangelink::production;

#define CHECK(expression)                                                       \
    do {                                                                        \
        if (!(expression)) {                                                    \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",                  \
                    __FILE__, __LINE__, #expression);                           \
            return false;                                                       \
        }                                                                       \
    } while (false)

#define CHECK_EQ(left, right) CHECK((left) == (right))

namespace {

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 19U);
    }
}

V5OperationalForwardRollbackDecision noForward() {
    const V5OperationalForwardRollbackDecision value = {
        V5OperationalForwardRollbackState::NotApplicable,
        OtaReconcileAction::Quarantine,
        OtaReconcileReason::ObservationIncomplete,
    };
    return value;
}

class FakeRootOps final : public V5OperationalBootRootOps {
public:
    FakeRootOps()
        : durable(V5OperationalBootCheckpoint::CutoverArmedConfirmed),
          commit_result(V5OperationalBootStepStatus::Ok),
          consume_result(V5OperationalBootStepStatus::Ok),
          verify_result(V5OperationalBootStepStatus::Ok),
          commit_persists_on_failure(false),
          consume_persists_on_failure(false), permit_ready(false),
          inspect_calls(0), commit_calls(0), consume_calls(0),
          verify_calls(0) {}

    V5OperationalBootInspection inspect(
        const V5OperationalBootContext &,
        V5ActiveWritePermit &
    ) override {
        ++inspect_calls;
        permit_ready = false;
        V5OperationalBootStepStatus status =
            V5OperationalBootStepStatus::Ok;
        if (durable == V5OperationalBootCheckpoint::Quarantined) {
            status = V5OperationalBootStepStatus::Quarantined;
        } else if (durable ==
                       V5OperationalBootCheckpoint::RecoveryRequired) {
            status = V5OperationalBootStepStatus::RecoveryRequired;
        }
        V5OperationalForwardRollbackDecision forward = noForward();
        if (durable ==
                V5OperationalBootCheckpoint::ActiveForwardTransaction) {
            forward.state =
                V5OperationalForwardRollbackState::RollbackRequired;
            forward.coordinator_action =
                OtaReconcileAction::RollbackRunningImage;
            forward.reason = OtaReconcileReason::LocalHealthFailed;
        }
        const V5OperationalBootInspection result = {
            durable, status, MigrationAuthorityStatus::Ok,
            OtaJournalStatus::Ok, V5CapsuleStatus::Ok,
            MigrationLifecycleStatus::Ok, forward,
        };
        return result;
    }

    V5OperationalBootStepStatus commitOrVerifyActive(
        const V5OperationalBootContext &
    ) override {
        ++commit_calls;
        if (commit_result == V5OperationalBootStepStatus::Ok ||
            commit_persists_on_failure) {
            durable = V5OperationalBootCheckpoint::
                ActiveConfirmedPendingConsume;
        }
        const V5OperationalBootStepStatus result = commit_result;
        commit_result = V5OperationalBootStepStatus::Ok;
        commit_persists_on_failure = false;
        return result;
    }

    V5OperationalBootStepStatus consumeConfirmedTerminal() override {
        ++consume_calls;
        if (consume_result == V5OperationalBootStepStatus::Ok ||
            consume_persists_on_failure) {
            durable = V5OperationalBootCheckpoint::ActiveLogicalNone;
        }
        const V5OperationalBootStepStatus result = consume_result;
        consume_result = V5OperationalBootStepStatus::Ok;
        consume_persists_on_failure = false;
        return result;
    }

    V5OperationalBootStepStatus verifyLiveRootsAndIssuePermit(
        const V5OperationalBootContext &,
        V5ActiveWritePermit &
    ) override {
        ++verify_calls;
        permit_ready = verify_result == V5OperationalBootStepStatus::Ok;
        const V5OperationalBootStepStatus result = verify_result;
        verify_result = V5OperationalBootStepStatus::Ok;
        return result;
    }

    bool activePermitReady(const V5ActiveWritePermit &) const override {
        return permit_ready;
    }

    V5OperationalBootCheckpoint durable;
    V5OperationalBootStepStatus commit_result;
    V5OperationalBootStepStatus consume_result;
    V5OperationalBootStepStatus verify_result;
    bool commit_persists_on_failure;
    bool consume_persists_on_failure;
    bool permit_ready;
    size_t inspect_calls;
    size_t commit_calls;
    size_t consume_calls;
    size_t verify_calls;
};

V5OperationalBootContext context() {
    static OtaBootObservation observation = {};
    static uint8_t legacy[kLegacyPersistentV4EncodedBytes] = {};
    observation.status = OtaObservationStatus::Complete;
    observation.current_boot_session_nonce = 9;
    const V5OperationalBootContext value = {
        &observation, 11, {legacy, sizeof(legacy)},
    };
    return value;
}

bool testPowerCutOrdering() {
    V5ActiveWritePermit permit;
    const V5OperationalBootContext boot = context();

    {
        FakeRootOps roots;
        ProductionV5OperationalBoot coordinator(roots);
        const ProductionV5OperationalBootResult result =
            coordinator.reconcile(boot, permit);
        CHECK_EQ(result.status,
                 ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        CHECK(result.active_runtime_allowed);
        CHECK_EQ(roots.inspect_calls, 1U);
        CHECK_EQ(roots.commit_calls, 1U);
        CHECK_EQ(roots.consume_calls, 1U);
        CHECK_EQ(roots.verify_calls, 1U);
    }

    // Authority may be fully committed even if the persistence callback
    // reports failure.  The reboot must inspect ACTIVE+CONFIRMED and never skip
    // durable terminal consumption.
    {
        FakeRootOps roots;
        roots.commit_result = V5OperationalBootStepStatus::StorageFailure;
        roots.commit_persists_on_failure = true;
        ProductionV5OperationalBoot first_boot(roots);
        ProductionV5OperationalBootResult result =
            first_boot.reconcile(boot, permit);
        CHECK_EQ(result.status,
                 ProductionV5OperationalBootStatus::RecoveryRequired);
        CHECK(!result.active_runtime_allowed);
        CHECK_EQ(roots.durable, V5OperationalBootCheckpoint::
                                    ActiveConfirmedPendingConsume);
        CHECK_EQ(roots.consume_calls, 0U);
        CHECK_EQ(roots.verify_calls, 0U);

        ProductionV5OperationalBoot reboot(roots);
        result = reboot.reconcile(boot, permit);
        CHECK_EQ(result.status,
                 ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        CHECK_EQ(roots.commit_calls, 2U);
        CHECK_EQ(roots.consume_calls, 1U);
        CHECK_EQ(roots.verify_calls, 1U);
    }

    // A terminal-consume readback failure can likewise leave logical NONE.
    // The reboot goes directly to live-root revalidation; it never republishes
    // Active or consumes the receipt twice.
    {
        FakeRootOps roots;
        roots.consume_result = V5OperationalBootStepStatus::StorageFailure;
        roots.consume_persists_on_failure = true;
        ProductionV5OperationalBoot first_boot(roots);
        ProductionV5OperationalBootResult result =
            first_boot.reconcile(boot, permit);
        CHECK_EQ(result.status,
                 ProductionV5OperationalBootStatus::RecoveryRequired);
        CHECK_EQ(roots.durable,
                 V5OperationalBootCheckpoint::ActiveLogicalNone);
        CHECK_EQ(roots.verify_calls, 0U);
        const size_t commits = roots.commit_calls;
        const size_t consumes = roots.consume_calls;

        ProductionV5OperationalBoot reboot(roots);
        result = reboot.reconcile(boot, permit);
        CHECK_EQ(result.status,
                 ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        CHECK_EQ(roots.commit_calls, commits);
        CHECK_EQ(roots.consume_calls, consumes);
        CHECK_EQ(roots.verify_calls, 1U);
    }

    // Logical NONE is not itself a service permit.  Every boot must re-read all
    // live roots; a mismatch remains closed and can be retried only after a
    // fresh inspection.
    {
        FakeRootOps roots;
        roots.durable = V5OperationalBootCheckpoint::ActiveLogicalNone;
        roots.verify_result =
            V5OperationalBootStepStatus::EvidenceMismatch;
        ProductionV5OperationalBoot first_boot(roots);
        ProductionV5OperationalBootResult result =
            first_boot.reconcile(boot, permit);
        CHECK_EQ(result.status,
                 ProductionV5OperationalBootStatus::EvidenceMismatch);
        CHECK(!result.active_runtime_allowed);
        CHECK_EQ(roots.commit_calls, 0U);
        CHECK_EQ(roots.consume_calls, 0U);

        ProductionV5OperationalBoot reboot(roots);
        result = reboot.reconcile(boot, permit);
        CHECK_EQ(result.status,
                 ProductionV5OperationalBootStatus::ActiveRuntimeReady);
        CHECK_EQ(roots.verify_calls, 2U);
    }

    return true;
}

bool testForwardRollbackRouting() {
    FakeRootOps roots;
    roots.durable =
        V5OperationalBootCheckpoint::ActiveForwardTransaction;
    ProductionV5OperationalBoot coordinator(roots);
    V5ActiveWritePermit permit;
    const ProductionV5OperationalBootResult result =
        coordinator.reconcile(context(), permit);
    CHECK_EQ(result.status,
             ProductionV5OperationalBootStatus::ForwardRollbackRequired);
    CHECK(!result.active_runtime_allowed);
    CHECK_EQ(result.forward_rollback.state,
             V5OperationalForwardRollbackState::RollbackRequired);
    CHECK_EQ(roots.commit_calls, 0U);
    CHECK_EQ(roots.consume_calls, 0U);
    CHECK_EQ(roots.verify_calls, 0U);
    return true;
}

OtaImageCapabilityBinding capability(uint32_t image_length) {
    OtaImageCapabilityBinding value = {};
    memcpy(value.product_id, kRangeLinkOtaProductId,
           sizeof(value.product_id));
    value.role = OtaImageRole::V5Operational;
    value.reader_abi = kMigrationV5ReaderAbi;
    value.writer_schema = kMigrationV5ReaderAbi;
    value.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kMigrationV5ReaderAbi);
    value.journal_abi = kRangeLinkOtaJournalAbi;
    value.authority_abi = kRangeLinkMigrationAuthorityAbi;
    value.verified_image_length = image_length;
    return value;
}

OtaJournalRecord forwardJournal(OtaJournalPhase phase) {
    OtaJournalRecord record = {};
    record.schema_version = kOtaJournalSchemaVersion;
    record.generation = static_cast<uint64_t>(phase) + 17U;
    record.phase = phase;
    OtaJournalTransaction &tx = record.transaction;
    tx.kind = OtaTransactionKind::OperationalUpdate;
    fillBytes(tx.transaction_digest, sizeof(tx.transaction_digest), 0x11);
    fillBytes(tx.board_id, sizeof(tx.board_id), 0x31);
    tx.source_partition = {
        OtaImageSlot::Ota0, kMigrationOta0PartitionAddress,
        kMigrationOperationalPartitionBytes,
    };
    tx.target_partition = {
        OtaImageSlot::Ota1, kMigrationOta1PartitionAddress,
        kMigrationOperationalPartitionBytes,
    };
    tx.source_image_size = UINT32_C(0x101000);
    tx.target_image_size = UINT32_C(0x121000);
    tx.source_software_version = 30;
    tx.target_software_version = 31;
    tx.source_secure_version = 7;
    tx.source_minimum_secure_version = 7;
    tx.target_secure_version = 7;
    fillBytes(tx.source_image_digest,
              sizeof(tx.source_image_digest), 0x41);
    fillBytes(tx.target_image_digest,
              sizeof(tx.target_image_digest), 0x51);
    tx.source_capability = capability(tx.source_image_size);
    tx.target_capability = capability(tx.target_image_size);
    tx.persistent_state_generation = 19;
    tx.persistent_state_installed_software_version =
        tx.source_software_version;
    fillBytes(tx.persistent_state_digest,
              sizeof(tx.persistent_state_digest), 0x61);
    fillBytes(tx.target_persistent_state_digest,
              sizeof(tx.target_persistent_state_digest), 0x71);
    return record;
}

OtaObservedImage observed(
    const OtaPartitionIdentity &partition,
    uint32_t image_size,
    const uint8_t digest[32],
    uint64_t software_version,
    uint32_t secure_version,
    OtaPlatformImageState state,
    const OtaImageCapabilityBinding &image_capability
) {
    OtaObservedImage image = {};
    image.evidence_status = OtaImageEvidenceStatus::Verified;
    image.partition = partition;
    image.image_size = image_size;
    memcpy(image.image_digest, digest, sizeof(image.image_digest));
    image.software_version = software_version;
    image.secure_version = secure_version;
    image.state = state;
    image.capability = image_capability;
    return image;
}

OtaBootObservation sourceObservation(
    const OtaJournalRecord &record,
    OtaPlatformImageState target_state
) {
    const OtaJournalTransaction &tx = record.transaction;
    OtaBootObservation observation = {};
    observation.status = OtaObservationStatus::Complete;
    observation.journal_quality = OtaJournalQuality::Clean;
    observation.current_boot_session_nonce = 77;
    observation.canonical_ota0 = {
        OtaImageSlot::Ota0, kMigrationOta0PartitionAddress,
        kMigrationOperationalPartitionBytes,
    };
    observation.canonical_ota1 = {
        OtaImageSlot::Ota1, kMigrationOta1PartitionAddress,
        kMigrationOperationalPartitionBytes,
    };
    observation.running_partition = tx.source_partition;
    observation.boot_partition = tx.source_partition;
    observation.running_state = OtaPlatformImageState::Valid;
    observation.source = observed(
        tx.source_partition, tx.source_image_size,
        tx.source_image_digest, tx.source_software_version,
        tx.source_secure_version, OtaPlatformImageState::Valid,
        tx.source_capability);
    observation.target = observed(
        tx.target_partition, tx.target_image_size,
        tx.target_image_digest, tx.target_software_version,
        tx.target_secure_version, target_state, tx.target_capability);
    observation.running_image = observation.source;
    observation.protected_state.status = OtaProtectedStateStatus::Loaded;
    observation.protected_state.board_identity_provisioned = true;
    memcpy(observation.protected_state.board_id, tx.board_id,
           sizeof(observation.protected_state.board_id));
    observation.protected_state.active_generation =
        tx.persistent_state_generation;
    memcpy(observation.protected_state.active_digest,
           tx.persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        tx.persistent_state_installed_software_version;
    observation.protected_state.minimum_secure_version =
        tx.source_minimum_secure_version;
    observation.hardware_secure_floor_status =
        OtaHardwareSecureFloorStatus::Complete;
    observation.hardware_secure_floor = tx.source_secure_version;
    observation.local_health = OtaLocalHealth::Pending;
    return observation;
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

void setTargetRoot(
    const OtaJournalRecord &record,
    OtaBootObservation &observation
) {
    observation.protected_state.active_generation =
        record.transaction.persistent_state_generation + 1U;
    memcpy(observation.protected_state.active_digest,
           record.transaction.target_persistent_state_digest,
           sizeof(observation.protected_state.active_digest));
    observation.protected_state.installed_software_version =
        record.transaction.target_software_version;
    observation.protected_state.minimum_secure_version =
        record.transaction.target_secure_version;
}

MigrationAuthorityRecord activeAuthority(
    const OtaJournalRecord &record
) {
    MigrationAuthorityRecord authority = {};
    authority.phase = MigrationPhase::Active;
    authority.secure_floor.source_image_secure_version =
        record.transaction.source_secure_version;
    authority.secure_floor.observed_hardware_secure_floor =
        record.transaction.source_secure_version;
    authority.primary_image.partition_type = kMigrationAppPartitionType;
    authority.primary_image.partition_subtype =
        kMigrationOta0PartitionSubtype;
    authority.primary_image.reader_abi = kMigrationV5ReaderAbi;
    authority.primary_image.partition_address =
        record.transaction.source_partition.address;
    authority.primary_image.partition_size =
        record.transaction.source_partition.size;
    authority.primary_image.image_length =
        record.transaction.source_image_size;
    authority.primary_image.software_version =
        record.transaction.source_software_version;
    authority.primary_image.secure_version =
        record.transaction.source_secure_version;
    memcpy(authority.primary_image.image_sha256,
           record.transaction.source_image_digest,
           sizeof(authority.primary_image.image_sha256));
    return authority;
}

bool testForwardRollbackContract() {
    OtaJournalRecord record = forwardJournal(
        OtaJournalPhase::RunningPending);
    CHECK_EQ(validateOtaJournalRecord(record), OtaJournalStatus::Ok);
    const MigrationAuthorityRecord authority = activeAuthority(record);

    OtaBootObservation failure = targetObservation(
        record, OtaPlatformImageState::PendingVerify);
    failure.local_health = OtaLocalHealth::Failed;
    V5OperationalForwardRollbackDecision decision =
        evaluateV5OperationalForwardRollback(
            authority, record, failure);
    CHECK_EQ(decision.state,
             V5OperationalForwardRollbackState::RollbackRequired);
    CHECK_EQ(decision.coordinator_action,
             OtaReconcileAction::RollbackRunningImage);

    OtaBootObservation rolled_back = sourceObservation(
        record, OtaPlatformImageState::Aborted);
    decision = evaluateV5OperationalForwardRollback(
        authority, record, rolled_back);
    CHECK_EQ(decision.state,
             V5OperationalForwardRollbackState::RollbackObserved);
    CHECK_EQ(decision.coordinator_action,
             OtaReconcileAction::ResetAfterObservedRollback);

    OtaJournalRecord confirmed = forwardJournal(OtaJournalPhase::Confirmed);
    OtaBootObservation confirmed_observation = targetObservation(
        confirmed, OtaPlatformImageState::Valid);
    confirmed_observation.local_health = OtaLocalHealth::Passed;
    setTargetRoot(confirmed, confirmed_observation);
    decision = evaluateV5OperationalForwardRollback(
        activeAuthority(confirmed), confirmed, confirmed_observation);
    CHECK_EQ(decision.state,
             V5OperationalForwardRollbackState::ForwardCommitPending);

    OtaJournalRecord wrong_role = record;
    wrong_role.transaction.target_capability.role =
        OtaImageRole::CompatibilityOperational;
    decision = evaluateV5OperationalForwardRollback(
        authority, wrong_role, failure);
    CHECK_EQ(decision.state,
             V5OperationalForwardRollbackState::Quarantined);

    OtaJournalRecord none = {};
    initializeOtaJournalNone(none);
    OtaBootObservation stable = sourceObservation(
        record, OtaPlatformImageState::Undefined);
    stable.local_health = OtaLocalHealth::Passed;
    decision = evaluateV5OperationalForwardRollback(
        authority, none, stable);
    CHECK_EQ(decision.state,
             V5OperationalForwardRollbackState::StableActive);
    return true;
}

} // namespace

int main() {
    const struct {
        const char *name;
        bool (*test)();
    } tests[] = {
        {"V5 operational boot power-cut ordering", testPowerCutOrdering},
        {"V5 operational forward rollback routing", testForwardRollbackRouting},
        {"V5 operational forward rollback contract", testForwardRollbackContract},
    };
    size_t passed = 0;
    for (const auto &entry : tests) {
        if (!entry.test()) {
            fprintf(stderr, "[FAIL] %s\n", entry.name);
            return 1;
        }
        ++passed;
        printf("[PASS] %s\n", entry.name);
    }
    printf("V5 operational boot: PASS (%zu tests)\n", passed);
    return 0;
}
