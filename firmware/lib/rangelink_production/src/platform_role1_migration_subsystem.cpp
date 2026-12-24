#include "rangelink_production/platform_role1_migration_subsystem.h"

#if defined(ARDUINO_ARCH_ESP32) && \
    defined(RANGELINK_OTA_IMAGE_ROLE) && RANGELINK_OTA_IMAGE_ROLE == 1

#include <esp_heap_caps.h>
#include <new>
#include <stddef.h>
#include <string.h>
#include <utility>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/ble_application.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/ota_coordinator.h"
#include "rangelink_production/ota_journal.h"
#include "rangelink_production/platform_ble.h"
#include "rangelink_production/platform_clock.h"
#include "rangelink_production/platform_lan.h"
#include "rangelink_production/platform_migration.h"
#include "rangelink_production/platform_ota.h"
#include "rangelink_production/platform_role1_cutover_parking_adapter.h"
#include "rangelink_production/platform_role1_migration_boot_reconciler.h"
#include "rangelink_production/platform_role1_migration_continuation.h"
#include "rangelink_production/platform_role1_migration_journal.h"
#include "rangelink_production/platform_role1_migration_transport.h"
#include "rangelink_production/platform_role1_rescue_installer.h"
#include "rangelink_production/platform_security.h"
#include "rangelink_production/platform_uwb.h"
#include "rangelink_production/platform_wifi.h"
#include "rangelink_production/ranging_authorization.h"
#include "rangelink_production/role1_migration_boot_resources.h"
#include "rangelink_production/role1_migration_transport_service.h"
#include "rangelink_production/role1_replay_floor_catchup.h"
#include "rangelink_production/state_capsule_v5.h"
#include "rangelink_production/trusted_role1_migration_plan.h"

namespace rangelink {
namespace production {
namespace {

template <typename T>
class InPlace final {
public:
    InPlace() : value_(nullptr) {}
    ~InPlace() { reset(); }
    InPlace(const InPlace &) = delete;
    InPlace &operator=(const InPlace &) = delete;

    template <typename... Args>
    T *emplace(Args &&...args) {
        if (value_ != nullptr) return nullptr;
        value_ = new (static_cast<void *>(storage_))
            T(std::forward<Args>(args)...);
        return value_;
    }

    void reset() {
        if (value_ == nullptr) return;
        value_->~T();
        CryptoProvider::secureZero(storage_, sizeof(storage_));
        value_ = nullptr;
    }

    T *get() { return value_; }
    const T *get() const { return value_; }

private:
    alignas(T) uint8_t storage_[sizeof(T)];
    T *value_;
};

struct Role1BootReconcileWorkingSet final {
    Role1MigrationBootWorkingSet core;
    InPlace<EspOtaCoordinatorPlatform> terminal_observer;
    InPlace<OtaBootCoordinator> terminal_boot_coordinator;
    InPlace<VerifiedOtaTerminalReceipt> terminal_proof;
    InPlace<V5LoadedCapsuleEvidence> capsule_evidence;
    InPlace<Role1ReplayFloorCatchUpCoordinator> catchup;
    InPlace<ProductionRole1MigrationConsumedLiveRootVerifier> live_roots;
    InPlace<ProductionRole1MigrationBootReconciler> boot;
    OtaJournalRecord ota_record;
    OtaTerminalReceipt terminal_receipt;
    Role1MigrationTransportRecord transport_record;
    MigrationAuthorityRecord authority_record;
    MigrationAuthorityMetadata authority_metadata;
    Role1CompatibilityCheckpointRecord checkpoint_record;
    Role1CompatibilityCheckpointMetadata checkpoint_metadata;
    V5LegacySourceIdentity live_source;
    OtaBootObservation terminal_observation;
    V5CapsuleMetadata capsule_metadata;
    InPlace<AtomicRole1MigrationTransportJournal> pre_freeze_verifier;
    Role1MigrationTransportRecord pre_freeze_record;
    Role1MigrationTransportBootDecision pre_freeze_decision;
    Role1MigrationTransportPreFreezeIntent pre_freeze_intent;
    bool active;

    Role1BootReconcileWorkingSet()
        : core{}, terminal_observer{}, terminal_boot_coordinator{},
          terminal_proof{}, capsule_evidence{}, catchup{}, live_roots{},
          boot{}, ota_record{}, terminal_receipt{},
          transport_record{}, authority_record{}, authority_metadata{},
          checkpoint_record{}, checkpoint_metadata{}, live_source{},
          terminal_observation{}, capsule_metadata{},
          pre_freeze_verifier{}, pre_freeze_record{}, pre_freeze_decision{},
          pre_freeze_intent{}, active(false) {}

    ~Role1BootReconcileWorkingSet() { finish(); }

    bool idle() const {
        return !active && core.idle() &&
            terminal_observer.get() == nullptr &&
            terminal_boot_coordinator.get() == nullptr &&
            terminal_proof.get() == nullptr &&
            capsule_evidence.get() == nullptr && catchup.get() == nullptr &&
            live_roots.get() == nullptr && boot.get() == nullptr &&
            pre_freeze_verifier.get() == nullptr;
    }

    bool begin() {
        if (!idle()) return false;
        CryptoProvider::secureZero(&ota_record, sizeof(ota_record));
        CryptoProvider::secureZero(&terminal_receipt,
                                   sizeof(terminal_receipt));
        CryptoProvider::secureZero(&transport_record,
                                   sizeof(transport_record));
        CryptoProvider::secureZero(&authority_record,
                                   sizeof(authority_record));
        CryptoProvider::secureZero(&authority_metadata,
                                   sizeof(authority_metadata));
        CryptoProvider::secureZero(&checkpoint_record,
                                   sizeof(checkpoint_record));
        CryptoProvider::secureZero(&checkpoint_metadata,
                                   sizeof(checkpoint_metadata));
        CryptoProvider::secureZero(&live_source, sizeof(live_source));
        CryptoProvider::secureZero(&terminal_observation,
                                   sizeof(terminal_observation));
        CryptoProvider::secureZero(&capsule_metadata,
                                   sizeof(capsule_metadata));
        active = true;
        if (terminal_proof.emplace() == nullptr ||
            capsule_evidence.emplace() == nullptr) {
            finish();
            return false;
        }
        return true;
    }

    void finish() {
        boot.reset();
        live_roots.reset();
        catchup.reset();
        clearTerminalObservation();
        capsule_evidence.reset();
        terminal_proof.reset();
        CryptoProvider::secureZero(&ota_record, sizeof(ota_record));
        CryptoProvider::secureZero(&terminal_receipt,
                                   sizeof(terminal_receipt));
        CryptoProvider::secureZero(&transport_record,
                                   sizeof(transport_record));
        CryptoProvider::secureZero(&authority_record,
                                   sizeof(authority_record));
        CryptoProvider::secureZero(&authority_metadata,
                                   sizeof(authority_metadata));
        CryptoProvider::secureZero(&checkpoint_record,
                                   sizeof(checkpoint_record));
        CryptoProvider::secureZero(&checkpoint_metadata,
                                   sizeof(checkpoint_metadata));
        CryptoProvider::secureZero(&live_source, sizeof(live_source));
        CryptoProvider::secureZero(&capsule_metadata,
                                   sizeof(capsule_metadata));
        clearPreFreezeEvidence();
        active = false;
    }

    void clearTerminalObservation() {
        EspOtaCoordinatorPlatform *observer = terminal_observer.get();
        if (observer != nullptr) observer->endScratchSession();
        terminal_boot_coordinator.reset();
        terminal_observer.reset();
        CryptoProvider::secureZero(&terminal_observation,
                                   sizeof(terminal_observation));
    }

    void clearPreFreezeEvidence() {
        pre_freeze_verifier.reset();
        CryptoProvider::secureZero(&pre_freeze_record,
                                   sizeof(pre_freeze_record));
        CryptoProvider::secureZero(&pre_freeze_decision,
                                   sizeof(pre_freeze_decision));
        CryptoProvider::secureZero(&pre_freeze_intent,
                                   sizeof(pre_freeze_intent));
    }
};

class Role1BootReconcileAttempt final {
public:
    explicit Role1BootReconcileAttempt(
        Role1BootReconcileWorkingSet &working
    ) : working_(working) {}
    ~Role1BootReconcileAttempt() { working_.finish(); }
    Role1BootReconcileAttempt(const Role1BootReconcileAttempt &) = delete;
    Role1BootReconcileAttempt &operator=(
        const Role1BootReconcileAttempt &) = delete;

private:
    Role1BootReconcileWorkingSet &working_;
};

// Retained phase-12 sessions need only two fresh physical journal records and
// their typed observation/decision after the large boot reconciler graph has
// been destroyed.  Keeping this narrow, non-borrowable set in the runtime
// owner avoids retaining the 20+ KiB boot-only graph across Wi-Fi/TLS startup.
struct Role1Phase12ConsumeWorkingSet final {
    OtaJournalRecord ota_record;
    Role1MigrationTransportRecord transport_record;
    Role1MigrationTransportBootDecision transport_decision;
    OtaBootObservation terminal_observation;
    bool active;

    Role1Phase12ConsumeWorkingSet()
        : ota_record{}, transport_record{}, transport_decision{},
          terminal_observation{}, active(false) {}

    ~Role1Phase12ConsumeWorkingSet() { finish(); }

    bool begin() {
        if (active) return false;
        finish();
        active = true;
        return true;
    }

    void finish() {
        CryptoProvider::secureZero(&ota_record, sizeof(ota_record));
        CryptoProvider::secureZero(&transport_record,
                                   sizeof(transport_record));
        CryptoProvider::secureZero(&transport_decision,
                                   sizeof(transport_decision));
        CryptoProvider::secureZero(&terminal_observation,
                                   sizeof(terminal_observation));
        active = false;
    }
};

class Role1Phase12ConsumeAttempt final {
public:
    explicit Role1Phase12ConsumeAttempt(
        Role1Phase12ConsumeWorkingSet &working,
        bool acquired
    ) : working_(working), acquired_(acquired) {}
    ~Role1Phase12ConsumeAttempt() {
        if (acquired_) working_.finish();
    }
    Role1Phase12ConsumeAttempt(const Role1Phase12ConsumeAttempt &) = delete;
    Role1Phase12ConsumeAttempt &operator=(
        const Role1Phase12ConsumeAttempt &) = delete;

private:
    Role1Phase12ConsumeWorkingSet &working_;
    bool acquired_;
};

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, length);
}

bool campaignEqual(
    const Role1MigrationTransportCampaignBinding &left,
    const Role1MigrationTransportCampaignBinding &right
) {
    return core::fixedBytesEqual(left.board_id, right.board_id) &&
        left.board_epoch == right.board_epoch &&
        core::fixedBytesEqual(
            left.pairing_credential_id, right.pairing_credential_id) &&
        left.credential_key_id == right.credential_key_id &&
        left.credential_generation == right.credential_generation &&
        left.credential_epoch == right.credential_epoch &&
        left.frozen_v4_generation == right.frozen_v4_generation &&
        bytesEqual(left.frozen_v4_digest, right.frozen_v4_digest,
                   sizeof(left.frozen_v4_digest)) &&
        bytesEqual(left.signed_manifest_digest,
                   right.signed_manifest_digest,
                   sizeof(left.signed_manifest_digest)) &&
        core::fixedBytesEqual(
            left.root_campaign_operation_id,
            right.root_campaign_operation_id);
}

bool inspectLiveV4SourceReadOnly(
    AtomicPersistentStore &state_store,
    AtomicPersistentStore::ScratchLease &scratch,
    StateBlobStore &blobs,
    PersistentState &state,
    V5LegacySourceIdentity &source
) {
    CryptoProvider::secureZero(&source, sizeof(source));
    if (!state_store.loaded() || !scratch.valid() ||
        scratch.data() == nullptr ||
        scratch.capacity() < kPersistentImageMaximumBytes) {
        return false;
    }
    size_t encoded_length = 0;
    if (!blobs.readSlot(
            state_store.activeSlot(), scratch.data(), scratch.capacity(),
            encoded_length)) {
        return false;
    }
    const V5CapsuleStatus status = inspectLegacySourceForV5(
        scratch.data(), encoded_length, state, source);
    CryptoProvider::secureZero(scratch.data(), encoded_length);
    return status == V5CapsuleStatus::Ok &&
        source.schema == kPersistentSchemaVersionV4 &&
        source.encoded_length == kLegacyPersistentV4EncodedBytes &&
        source.storage_generation == state.storage_generation &&
        source.board_epoch == state.board_epoch;
}

bool preFreezeIntentEqual(
    const Role1MigrationTransportPreFreezeIntent &left,
    const Role1MigrationTransportPreFreezeIntent &right
) {
    return campaignEqual(left.expected_frozen_campaign,
                         right.expected_frozen_campaign) &&
        left.ingress_plane == right.ingress_plane &&
        left.expected_old_v4_generation ==
            right.expected_old_v4_generation &&
        bytesEqual(left.expected_old_v4_digest,
                   right.expected_old_v4_digest,
                   sizeof(left.expected_old_v4_digest)) &&
        core::fixedBytesEqual(left.initial_attempt_operation_id,
                              right.initial_attempt_operation_id) &&
        left.initial_session_serial == right.initial_session_serial &&
        left.frozen_v4_receive_floor == right.frozen_v4_receive_floor &&
        left.migration_open_sequence == right.migration_open_sequence &&
        left.reserved_transmit_begin == right.reserved_transmit_begin &&
        left.reserved_transmit_end == right.reserved_transmit_end;
}

bool makeRandomUuid(core::RequestId &output) {
    core::clearFixedBytes(output);
    if (CryptoProvider::randomBytes(output.bytes, sizeof(output.bytes)) !=
            CryptoStatus::Ok) {
        return false;
    }
    output.bytes[6] = static_cast<uint8_t>(
        (output.bytes[6] & 0x0FU) | 0x40U);
    output.bytes[8] = static_cast<uint8_t>(
        (output.bytes[8] & 0x3FU) | 0x80U);
    return !core::fixedBytesAreZero(output);
}

bool randomNonzeroU64(uint64_t &output) {
    output = 0;
    return CryptoProvider::randomBytes(
               reinterpret_cast<uint8_t *>(&output), sizeof(output)) ==
            CryptoStatus::Ok &&
        output != 0;
}

ProductionRole1MigrationSubsystemBootResult emptyResult() {
    ProductionRole1MigrationSubsystemBootResult output = {};
    output.mode = ProductionRole1MigrationSubsystemMode::Uninitialized;
    output.boot_status = static_cast<uint8_t>(
        ProductionRole1MigrationBootStatus::InvalidState);
    output.transport_status = static_cast<uint8_t>(
        Role1MigrationTransportStatus::NotLoaded);
    output.plan_status = static_cast<uint8_t>(
        TrustedRole1MigrationPlanStatus::InvalidState);
    output.transport_stage = 0;
    output.campaign_present = false;
    output.transport_attached = false;
    output.sticky_reason = ProductionRole1MigrationStickyReason::None;
    return output;
}

} // namespace

struct ProductionRole1MigrationSubsystem::Impl final
    : public Role1MigrationLanWriterBarrier,
      public Role1MigrationLanEntropyClock,
      public Role1CutoverParkingWriterBarrier,
      public Role1MaintenanceReceiptRecoveryEvidence {
    PersistentState &state;
    AtomicPersistentStore &state_store;
    EspProtectedNvsStore &protected_store;
    AtomicOtaJournalStore &ota_journal_store;
    ProductionLanBridge &lan;
    BoardBleApplication &application;
    ProductionBleGattServer &ble;
    ProductionUwbRadio &uwb;
    ProductionEpochClock &epoch_clock;
    WifiProvisioningRecovery &wifi;

    EspRole1RescueInstallerPlatformOps rescue_installer_platform;
    Role1RescueValidationBootRetryAuthorization phase12_boot_authorization;
    ProductionRole1MigrationPlanOwner plan_owner;
    EspRole1CompatibilityCheckpointBlobStore checkpoint_blobs;
    AtomicRole1CompatibilityCheckpointStore checkpoint;
    EspRole1MigrationTransportJournalBlobStore transport_blobs;
    Role1MigrationTransportJournalWorkingSet transport_journal_working;
    AtomicRole1MigrationTransportJournal transport_journal;
    Role1MigrationTransportJournalStrictObserver transport_observer;
    AtomicMigrationLifecycleLatch lifecycle;
    AtomicMigrationAuthorityStore authority;
    AtomicV5CapsuleStore capsules;
    EspMigrationEvidenceVerifier rescue_evidence;
    ProductionRole1MigrationLanPlatformOps lan_platform;
    EspRole1MigrationContinuationPlatformOps continuation_platform;
    ProductionRole1MigrationLocalContinuation continuation;
    ProductionRole1MigrationRuntimeFacade runtime;
    ProductionRole1MigrationRuntimePort runtime_port;
    ProductionRole1CutoverParkingAdapter cutover;
    Role1BootReconcileWorkingSet *boot_working;
    Role1Phase12ConsumeWorkingSet phase12_consume_working;

    InPlace<ProductionRole1MigrationTransportService> service;
    InPlace<ProductionRole1MigrationLanServicePort> service_port;
    InPlace<ProductionRole1MigrationLanTransport> transport;

    ProductionRole1MigrationSubsystemBootResult boot_result;
    ProductionRole1MigrationSubsystemMode current_mode;
    Role1MigrationTransportStatus early_journal_status;
    Role1MigrationTransportServiceStatus early_service_status;
    Role1MigrationTransportStage early_stage;
    Role1MigrationTransportRecord early_transport_record;
    Role1RescueValidationBootBindingStatus phase12_binding_status;
    ProductionRole1MigrationStickyReason sticky_reason;
    OtaJournalRecord phase12_ota_snapshot;
    Role1MigrationTransportRecord phase12_transport_snapshot;
    Role1MigrationTransportRecord phase12_transport_attempt_snapshot;
    alignas(max_align_t) uint8_t phase12_transport_compare_workspace[
        kRole1MigrationTransportSnapshotComparisonBytes];
    alignas(max_align_t) uint8_t phase12_ota_compare_workspace[
        kRole1OtaJournalSnapshotComparisonBytes];
    ProductionOtaBootGuard *phase12_guard;
    uint64_t phase12_preflight_observation_serial;
    uint64_t phase12_guard_observation_serial;
    uint64_t phase12_guard_boot_nonce;
    uint64_t phase12_authorization_serial;
    Role1MigrationAuthenticatedSessionBinding active_binding;
    core::RequestId active_operation;
    bool checkpoint_ready;
    bool transport_namespace_ready;
    bool campaign_present;
    bool early_recovery_window;
    bool early_recovery_boundary_consumed;
    bool early_cutover_recovery_window;
    bool cutover_preflight_attempted;
    bool cutover_preflight_complete;
    bool receipt_preflight_attempted;
    bool receipt_preflight_complete;
    bool phase12_preflight_attempted;
    bool phase12_candidate;
    bool phase12_authorization_attempted;
    bool phase12_authorization_outstanding;
    bool phase12_authorized;
    bool phase12_transport_attempt_bound;
    bool early_restart_required;
    bool normal_plane_locked;
    bool reservation_boundary_latched;
    bool all_normal_writers_quiesced;
    bool final_transport_attached;
    bool sticky_listener_started;
    bool cutover_boundary_latched;
    bool cutover_runtime_torn_down;
    bool cutover_teardown_restart_required;

    Impl(
        PersistentState &state_value,
        AtomicPersistentStore &state_store_value,
        EspProtectedNvsStore &protected_store_value,
        AtomicOtaJournalStore &ota_journal_store_value,
        ProductionLanBridge &lan_value,
        BoardBleApplication &application_value,
        ProductionBleGattServer &ble_value,
        ProductionUwbRadio &uwb_value,
        ProductionEpochClock &epoch_clock_value,
        WifiProvisioningRecovery &wifi_value,
        Role1BootReconcileWorkingSet &boot_working_value
    ) : state(state_value), state_store(state_store_value),
        protected_store(protected_store_value),
        ota_journal_store(ota_journal_store_value), lan(lan_value),
        application(application_value), ble(ble_value), uwb(uwb_value),
        epoch_clock(epoch_clock_value), wifi(wifi_value),
        rescue_installer_platform{}, phase12_boot_authorization{},
        plan_owner(rescue_installer_platform),
        checkpoint_blobs(protected_store_value), checkpoint{},
        transport_blobs(protected_store_value),
        transport_journal_working{},
        transport_journal(transport_journal_working),
        transport_observer(transport_journal_working),
        lifecycle{}, authority{}, capsules{}, rescue_evidence{},
        lan_platform{}, continuation_platform(lan_platform),
        continuation(
            continuation_platform, state_store_value,
            protected_store_value, lifecycle, protected_store_value,
            authority, protected_store_value, protected_store_value,
            capsules, protected_store_value, ota_journal_store_value,
            protected_store_value, checkpoint, checkpoint_blobs),
        runtime(plan_owner, continuation), runtime_port(runtime), cutover{},
        boot_working(&boot_working_value), phase12_consume_working{},
        service{}, service_port{}, transport{}, boot_result(emptyResult()),
        current_mode(ProductionRole1MigrationSubsystemMode::Uninitialized),
        early_journal_status(Role1MigrationTransportStatus::NotLoaded),
        early_service_status(
            Role1MigrationTransportServiceStatus::InvalidState),
        early_stage(Role1MigrationTransportStage::Prepared),
        early_transport_record{},
        phase12_binding_status(
            Role1RescueValidationBootBindingStatus::NotApplicable),
        sticky_reason(ProductionRole1MigrationStickyReason::None),
        phase12_ota_snapshot{}, phase12_transport_snapshot{},
        phase12_transport_attempt_snapshot{},
        phase12_transport_compare_workspace{},
        phase12_ota_compare_workspace{},
        phase12_guard(nullptr), phase12_preflight_observation_serial(0),
        phase12_guard_observation_serial(0), phase12_guard_boot_nonce(0),
        phase12_authorization_serial(0),
        active_binding{}, active_operation{}, checkpoint_ready(false),
        transport_namespace_ready(false), campaign_present(false),
        early_recovery_window(false),
        early_recovery_boundary_consumed(false),
        early_cutover_recovery_window(false),
        cutover_preflight_attempted(false),
        cutover_preflight_complete(false),
        receipt_preflight_attempted(false),
        receipt_preflight_complete(false),
        phase12_preflight_attempted(false), phase12_candidate(false),
        phase12_authorization_attempted(false),
        phase12_authorization_outstanding(false),
        phase12_authorized(false),
        phase12_transport_attempt_bound(false),
        early_restart_required(false),
        normal_plane_locked(true), reservation_boundary_latched(false),
        all_normal_writers_quiesced(false),
        final_transport_attached(false), sticky_listener_started(false),
        cutover_boundary_latched(false),
        cutover_runtime_torn_down(false),
        cutover_teardown_restart_required(false) {}

    void destroyBootWorkingSet() {
        if (boot_working == nullptr) return;
        boot_working->~Role1BootReconcileWorkingSet();
        CryptoProvider::secureZero(boot_working, sizeof(*boot_working));
        heap_caps_free(boot_working);
        boot_working = nullptr;
    }

    bool releaseBootWorkingSetBeforeNetwork() {
        const bool terminal_mode =
            current_mode == ProductionRole1MigrationSubsystemMode::
                CutoverParking ||
            current_mode == ProductionRole1MigrationSubsystemMode::
                StickyResumeOnly ||
            current_mode == ProductionRole1MigrationSubsystemMode::
                NoCampaign ||
            current_mode == ProductionRole1MigrationSubsystemMode::
                NormalRuntimeAllowed;
        const Role1MigrationBootWorkingSetReleaseFacts facts{
            boot_working != nullptr,
            terminal_mode && boot_result.mode == current_mode &&
                receipt_preflight_complete,
            boot_working != nullptr && boot_working->idle(),
            !phase12_consume_working.active,
            !early_recovery_window && !early_cutover_recovery_window,
            !lan.running() && !ble.running() && !uwb.running() &&
                !wifi.connected() && !wifi.provisioningActive(),
        };
        if (role1MigrationBootWorkingSetReleaseDecision(facts) !=
            Role1MigrationBootWorkingSetReleaseDecision::Release) {
            return false;
        }
        destroyBootWorkingSet();
        return true;
    }

    bool releasePhase12Guard() {
        ProductionOtaBootGuard *guard = phase12_guard;
        phase12_guard = nullptr;
        phase12_guard_observation_serial = 0;
        phase12_guard_boot_nonce = 0;
        if (guard == nullptr) return false;
        return ProductionRole1MigrationSubsystem::
            releaseRescueValidationBootGuard(*guard);
    }

    ~Impl() override {
        lan.stop();
        destroyFinalTransport();
        destroyBootWorkingSet();
        phase12_consume_working.finish();
        transport_blobs.end();
        CryptoProvider::secureZero(&active_binding,
                                   sizeof(active_binding));
        core::clearFixedBytes(active_operation);
        CryptoProvider::secureZero(&boot_result, sizeof(boot_result));
        CryptoProvider::secureZero(
            &early_transport_record, sizeof(early_transport_record));
        CryptoProvider::secureZero(&phase12_ota_snapshot,
                                   sizeof(phase12_ota_snapshot));
        CryptoProvider::secureZero(&phase12_transport_snapshot,
                                   sizeof(phase12_transport_snapshot));
        CryptoProvider::secureZero(
            &phase12_transport_attempt_snapshot,
            sizeof(phase12_transport_attempt_snapshot));
        CryptoProvider::secureZero(
            phase12_transport_compare_workspace,
            sizeof(phase12_transport_compare_workspace));
        CryptoProvider::secureZero(
            phase12_ota_compare_workspace,
            sizeof(phase12_ota_compare_workspace));
        phase12_guard = nullptr;
        phase12_preflight_observation_serial = 0;
        phase12_guard_observation_serial = 0;
        phase12_guard_boot_nonce = 0;
        phase12_authorization_serial = 0;
    }

    bool beginNamespacesAndPlatform() {
        if (transport_namespace_ready || early_recovery_window ||
            !protected_store.ready() || !state_store.loaded() ||
            lan.running() || ble.running() || uwb.running() ||
            wifi.connected() || wifi.provisioningActive()) {
            return false;
        }
        transport_namespace_ready = transport_blobs.begin();
        if (!transport_namespace_ready) return false;
        checkpoint_ready = checkpoint_blobs.begin();
        if (!lan_platform.beginForRunningRole1(
                state, state_store, protected_store, *this, *this)) {
            return false;
        }
        return true;
    }

    bool runEarlyTransportRecovery() {
        if (!transport_namespace_ready || service.get() != nullptr) {
            return false;
        }
        early_recovery_window = true;
        early_recovery_boundary_consumed = false;
        ProductionRole1MigrationTransportService *temporary = service.emplace(
            transport_journal, transport_blobs, runtime_port, lan_platform);
        if (temporary == nullptr) {
            early_recovery_window = false;
            return false;
        }
        early_service_status = temporary->initializeFromJournal();
        early_journal_status = temporary->lastJournalStatus();
        campaign_present = early_journal_status !=
            Role1MigrationTransportStatus::Empty;
        if (campaign_present &&
            early_journal_status == Role1MigrationTransportStatus::Ok) {
            early_stage = temporary->journalRecord().stage;
            early_transport_record = temporary->journalRecord();
        } else {
            CryptoProvider::secureZero(
                &early_transport_record,
                sizeof(early_transport_record));
        }
        early_restart_required = temporary->recoveryRestartRequired();
        const bool accepted =
            early_journal_status == Role1MigrationTransportStatus::Empty ||
            (early_journal_status == Role1MigrationTransportStatus::Ok &&
             (early_service_status ==
                  Role1MigrationTransportServiceStatus::Ok ||
              early_service_status ==
                  Role1MigrationTransportServiceStatus::KeepFrozen));
        service.reset();
        early_recovery_window = false;
        if (campaign_present) normal_plane_locked = true;
        if (!accepted || early_restart_required) {
            current_mode =
                early_journal_status ==
                        Role1MigrationTransportStatus::Quarantined ||
                    transport_journal.quarantined()
                ? ProductionRole1MigrationSubsystemMode::Quarantined
                : ProductionRole1MigrationSubsystemMode::RecoveryRequired;
            return false;
        }
        return true;
    }

    bool crossImageMaintenancePresent() const override {
        return campaign_present || cutover.durableRequestPending();
    }

    bool migrationOpenJournalAbsent() const override {
        return early_journal_status ==
                Role1MigrationTransportStatus::Empty &&
            transport_journal.loaded() &&
            !transport_journal.hasRecord() &&
            !transport_journal.quarantined();
    }

    bool migrationOpenCommitEvidence(
        const LanMaintenanceAdmission &admission,
        uint8_t image_hash[32]
    ) const override {
        if (image_hash == nullptr) return false;
        CryptoProvider::secureZero(image_hash, 32);
        const bool exact = admission.operation_kind ==
                LanMaintenanceOperationKind::MigrationOpen &&
            early_journal_status == Role1MigrationTransportStatus::Ok &&
            early_transport_record.ingress_plane ==
                Role1MaintenanceIngressPlane::DirectMaintenanceSession &&
            early_transport_record.attempt_history_count != 0 &&
            core::fixedBytesEqual(
                early_transport_record.campaign.root_campaign_operation_id,
                admission.campaign_operation_id) &&
            core::fixedBytesEqual(
                early_transport_record.attempt_operation_history[0],
                admission.attempt_operation_id) &&
            bytesEqual(
                early_transport_record.campaign.signed_manifest_digest,
                admission.artifact_hash, 32);
        return exact &&
            transport_journal.currentImageSha256(image_hash);
    }

    bool migrationCutoverDownstreamAnchor(
        bool &present,
        uint8_t image_hash[32]
    ) const override {
        return cutover_preflight_complete &&
            cutover.maintenanceAdmissionDownstreamAnchor(
                present, image_hash);
    }

    bool migrationCutoverCommitEvidence(
        const LanMaintenanceAdmission &admission,
        uint8_t image_hash[32]
    ) const override {
        return cutover_preflight_complete &&
            cutover.maintenanceAdmissionCommitEvidence(
                admission, image_hash);
    }

    bool preflightMaintenanceReceiptRecovery() {
        if (receipt_preflight_attempted || !cutover_preflight_attempted ||
            !cutover_preflight_complete || !cutover.ready() ||
            !transport_namespace_ready || service.get() != nullptr ||
            service_port.get() != nullptr || transport.get() != nullptr ||
            final_transport_attached || lan.running() || ble.running() ||
            uwb.running() || wifi.connected() ||
            wifi.provisioningActive()) {
            receipt_preflight_attempted = true;
            receipt_preflight_complete = false;
            normal_plane_locked = true;
            current_mode = ProductionRole1MigrationSubsystemMode::
                RecoveryRequired;
            return false;
        }
        receipt_preflight_attempted = true;
        receipt_preflight_complete =
            lan.preflightMaintenanceReceiptRecovery(
                state, state_store, protected_store, protected_store,
                *this);
        if (!receipt_preflight_complete) {
            normal_plane_locked = true;
            current_mode = ProductionRole1MigrationSubsystemMode::
                RecoveryRequired;
        }
        return receipt_preflight_complete;
    }

    void destroyFinalTransport() {
        transport.reset();
        service_port.reset();
        service.reset();
        final_transport_attached = false;
    }

    bool constructAndAttachFinalTransport() {
        if (final_transport_attached || service.get() != nullptr ||
            !transport_namespace_ready) {
            return false;
        }
        ProductionRole1MigrationTransportService *service_value =
            service.emplace(
                transport_journal, transport_blobs, runtime_port,
                lan_platform);
        if (service_value == nullptr) return false;
        ProductionRole1MigrationLanServicePort *port_value =
            service_port.emplace(*service_value);
        if (port_value == nullptr) {
            destroyFinalTransport();
            return false;
        }
        ProductionRole1MigrationLanTransport *transport_value =
            transport.emplace(*port_value);
        if (transport_value == nullptr ||
            !lan.attachRole1MigrationTransport(*transport_value)) {
            destroyFinalTransport();
            return false;
        }
        final_transport_attached = true;
        return true;
    }

    bool freshTerminalEvidence(
        AtomicPersistentStore::ScratchLease &scratch,
        OtaLocalHealth local_health,
        OtaJournalRecord &ota_record,
        OtaTerminalReceipt &receipt,
        VerifiedOtaTerminalReceipt &proof,
        V5LoadedCapsuleEvidence &capsule_evidence
    ) {
        if (boot_working == nullptr || !scratch.valid() || ota_record.phase !=
                OtaJournalPhase::RescueParked ||
            ota_journal_store.recoveredFromCorruptPeer() ||
            boot_working->terminal_observer.get() != nullptr ||
            boot_working->terminal_boot_coordinator.get() != nullptr) {
            return false;
        }
        Role1BootReconcileWorkingSet &working = *boot_working;

        EspOtaCoordinatorPlatform *observer =
            working.terminal_observer.emplace();
        OtaBootCoordinator *boot_coordinator =
            working.terminal_boot_coordinator.emplace();
        if (observer == nullptr || boot_coordinator == nullptr) {
            working.clearTerminalObservation();
            return false;
        }
        OtaBootObservation &observation = working.terminal_observation;
        CryptoProvider::secureZero(&observation, sizeof(observation));
        uint64_t boot_nonce = 0;
        const bool observer_begun = observer->begin(
            state, state_store, protected_store, scratch);
        bool ok = observer_begun && randomNonzeroU64(boot_nonce) &&
            boot_coordinator->beginBootSession(boot_nonce) &&
            observer->buildObservation(
                ota_record, OtaJournalQuality::Clean, local_health,
                observation);
        if (ok) boot_coordinator->populateVolatileEvidence(observation);
        if (ok) ok = makeOtaTerminalReceipt(
            ota_record, observation, receipt);
        if (ok) {
            ok = ota_journal_store.makeVerifiedTerminalReceipt(
                     protected_store, ota_record, observation, 1U, proof) ==
                OtaJournalStatus::Ok;
        }
        boot_nonce = 0;
        working.clearTerminalObservation();
        if (!ok) return false;

        MigrationAuthorityRecord &current_authority =
            working.authority_record;
        MigrationAuthorityMetadata &authority_metadata =
            working.authority_metadata;
        V5CapsuleMetadata &capsule_metadata = working.capsule_metadata;
        CryptoProvider::secureZero(&current_authority,
                                   sizeof(current_authority));
        CryptoProvider::secureZero(&authority_metadata,
                                   sizeof(authority_metadata));
        CryptoProvider::secureZero(&capsule_metadata,
                                   sizeof(capsule_metadata));
        const bool authority_loaded = authority.load(
                protected_store, protected_store, scratch.data(),
                scratch.capacity(), current_authority,
                authority_metadata) == MigrationAuthorityStatus::Ok;
        const bool capsule_loaded = authority_loaded &&
            capsules.loadReferenced(
                protected_store, current_authority.capsule, scratch.data(),
                scratch.capacity(), state, capsule_metadata) ==
                V5CapsuleStatus::Ok;
        const bool evidence_issued = capsule_loaded &&
            capsules.issueLoadedEvidence(
                protected_store, scratch.data(), scratch.capacity(),
                capsule_evidence) == V5CapsuleStatus::Ok;
        CryptoProvider::secureZero(&current_authority,
                                   sizeof(current_authority));
        CryptoProvider::secureZero(&authority_metadata,
                                   sizeof(authority_metadata));
        CryptoProvider::secureZero(&capsule_metadata,
                                   sizeof(capsule_metadata));
        return evidence_issued;
    }

    bool preflightCutoverRecovery(
        AtomicPersistentStore::ScratchLease &scratch
    ) {
        boot_result = emptyResult();
        boot_result.campaign_present = campaign_present;
        boot_result.transport_status =
            static_cast<uint8_t>(early_journal_status);
        boot_result.transport_stage = static_cast<uint8_t>(early_stage);
        if (cutover_preflight_attempted || !transport_namespace_ready ||
            !scratch.valid() || service.get() != nullptr ||
            service_port.get() != nullptr || transport.get() != nullptr ||
            final_transport_attached ||
            current_mode != ProductionRole1MigrationSubsystemMode::
                Uninitialized ||
            !normal_plane_locked || lan.running() || ble.running() ||
            uwb.running() || wifi.connected() || wifi.provisioningActive()) {
            current_mode = ProductionRole1MigrationSubsystemMode::
                RecoveryRequired;
            normal_plane_locked = true;
            boot_result.mode = current_mode;
            return false;
        }

        cutover_preflight_attempted = true;
        // The protected cutover request is a later authority family than the
        // old Consumed live-root verifier.  Recover it before any offline
        // application/RF probe and before that verifier: after CutoverArmed
        // (and every later parking boundary), the old
        // RescueVerified/LegacyPermitted/OTA-NONE tuple is intentionally no
        // longer true.  An empty store leaves this exact adapter owner ready
        // for a later authenticated live request.
        early_cutover_recovery_window = true;
        const bool cutover_started = cutover.begin(
            state, state_store, protected_store, ota_journal_store,
            transport_journal, transport_blobs, lifecycle, authority,
            capsules, *this, scratch);
        early_cutover_recovery_window = false;
        if (!cutover_started) {
            current_mode = cutover.quarantined()
                ? ProductionRole1MigrationSubsystemMode::Quarantined
                : ProductionRole1MigrationSubsystemMode::RecoveryRequired;
            normal_plane_locked = true;
            boot_result.mode = current_mode;
            return false;
        }
        cutover_preflight_complete = true;
        if (!cutover.durableRequestPending()) {
            return cutover.ready() &&
                current_mode == ProductionRole1MigrationSubsystemMode::
                    Uninitialized;
        }

        campaign_present = true;
        boot_result.campaign_present = true;
        const bool recovered =
            current_mode == ProductionRole1MigrationSubsystemMode::
                CutoverParking &&
            cutoverParkingRuntimeTornDown() &&
            cutover.cutoverAdvanceRequired();
        if (!recovered) {
            current_mode = cutover.quarantined()
                ? ProductionRole1MigrationSubsystemMode::Quarantined
                : ProductionRole1MigrationSubsystemMode::RecoveryRequired;
            normal_plane_locked = true;
        }
        boot_result.mode = current_mode;
        return recovered;
    }

    bool preflightRescueValidationWriteRecovery(
        AtomicPersistentStore::ScratchLease &scratch
    ) {
        if (phase12_preflight_attempted || !cutover_preflight_attempted ||
            !cutover_preflight_complete || !cutover.ready() ||
            !receipt_preflight_attempted ||
            !receipt_preflight_complete ||
            cutover.durableRequestPending() || !transport_namespace_ready ||
            boot_working == nullptr || !scratch.valid() ||
            service.get() != nullptr ||
            service_port.get() != nullptr || transport.get() != nullptr ||
            final_transport_attached ||
            current_mode != ProductionRole1MigrationSubsystemMode::
                Uninitialized ||
            !normal_plane_locked || lan.running() || ble.running() ||
            uwb.running() || wifi.connected() ||
            wifi.provisioningActive()) {
            current_mode = ProductionRole1MigrationSubsystemMode::
                RecoveryRequired;
            boot_result.mode = current_mode;
            return false;
        }
        phase12_preflight_attempted = true;
        boot_result = emptyResult();
        boot_result.campaign_present = campaign_present;
        boot_result.transport_status =
            static_cast<uint8_t>(early_journal_status);
        boot_result.transport_stage = static_cast<uint8_t>(early_stage);
        Role1BootReconcileWorkingSet &working = *boot_working;

        if (!working.begin()) {
            current_mode = ProductionRole1MigrationSubsystemMode::
                ResourceLimit;
            boot_result.mode = current_mode;
            return false;
        }
        Role1BootReconcileAttempt working_attempt(working);
        initializeOtaJournalNone(working.ota_record);
        const OtaJournalStatus ota_status = ota_journal_store.load(
            protected_store, working.ota_record);
        phase12_preflight_observation_serial =
            ota_journal_store.observationSerial();

        const bool phase12_selected =
            (ota_status == OtaJournalStatus::Ok ||
             ota_status == OtaJournalStatus::RepairRequired) &&
            working.ota_record.phase ==
                OtaJournalPhase::RescueValidationTargetWriteIntent;
        if (!phase12_selected) {
            phase12_binding_status =
                classifyRole1RescueValidationBootBinding(
                    early_journal_status, working.transport_record,
                    ota_status, working.ota_record,
                    Role1CompatibilityCheckpointStatus::NotLoaded,
                    working.checkpoint_record,
                    working.checkpoint_metadata,
                    MigrationAuthorityStatus::NotLoaded,
                    working.authority_record,
                    working.authority_metadata,
                    working.live_source);
            if (phase12_binding_status ==
                    Role1RescueValidationBootBindingStatus::NotApplicable) {
                return true;
            }
            current_mode = phase12_binding_status ==
                    Role1RescueValidationBootBindingStatus::ResourceLimit
                ? ProductionRole1MigrationSubsystemMode::ResourceLimit
                : phase12_binding_status ==
                        Role1RescueValidationBootBindingStatus::Quarantined
                    ? ProductionRole1MigrationSubsystemMode::Quarantined
                    : ProductionRole1MigrationSubsystemMode::RecoveryRequired;
            boot_result.mode = current_mode;
            return false;
        }

        Role1MigrationTransportBootDecision transport_decision = {};
        const Role1MigrationTransportStatus transport_status =
            transport_journal.load(
                transport_blobs, working.transport_record,
                transport_decision);
        const bool transport_observation_exact =
            transport_status == early_journal_status &&
            (transport_status != Role1MigrationTransportStatus::Ok ||
             (campaign_present &&
              working.transport_record.stage == early_stage));
        CryptoProvider::secureZero(&transport_decision,
                                   sizeof(transport_decision));
        if (!transport_observation_exact || !checkpoint_ready) {
            current_mode = !transport_observation_exact
                ? ProductionRole1MigrationSubsystemMode::Quarantined
                : ProductionRole1MigrationSubsystemMode::RecoveryRequired;
            boot_result.mode = current_mode;
            return false;
        }

        const Role1CompatibilityCheckpointStatus checkpoint_status =
            checkpoint.load(
                checkpoint_blobs, working.checkpoint_record,
                working.checkpoint_metadata);
        const MigrationAuthorityStatus authority_status =
            authority.inspectReadOnly(
                protected_store, protected_store, scratch.data(),
                scratch.capacity(), working.authority_record,
                working.authority_metadata);
        const bool live_source_ready = inspectLiveV4SourceReadOnly(
            state_store, scratch, protected_store, state,
            working.live_source);
        if (!live_source_ready) {
            current_mode = ProductionRole1MigrationSubsystemMode::
                RecoveryRequired;
            boot_result.mode = current_mode;
            return false;
        }

        phase12_binding_status =
            classifyRole1RescueValidationBootBinding(
                transport_status, working.transport_record,
                ota_status, working.ota_record, checkpoint_status,
                working.checkpoint_record,
                working.checkpoint_metadata, authority_status,
                working.authority_record,
                working.authority_metadata,
                working.live_source);
        switch (phase12_binding_status) {
            case Role1RescueValidationBootBindingStatus::StickyRetry:
                phase12_ota_snapshot = working.ota_record;
                phase12_transport_snapshot = working.transport_record;
                phase12_candidate = true;
                campaign_present = true;
                normal_plane_locked = true;
                current_mode = ProductionRole1MigrationSubsystemMode::
                    RescueValidationWritePreflightRequired;
                sticky_reason =
                    ProductionRole1MigrationStickyReason::
                        RescueValidationWriteRetry;
                boot_result.mode = current_mode;
                boot_result.campaign_present = true;
                boot_result.transport_status =
                    static_cast<uint8_t>(transport_status);
                boot_result.transport_stage = static_cast<uint8_t>(
                    working.transport_record.stage);
                boot_result.sticky_reason = sticky_reason;
                return true;
            case Role1RescueValidationBootBindingStatus::ResourceLimit:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    ResourceLimit;
                break;
            case Role1RescueValidationBootBindingStatus::Quarantined:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    Quarantined;
                break;
            default:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    RecoveryRequired;
                break;
        }
        normal_plane_locked = true;
        boot_result.mode = current_mode;
        return false;
    }

    ProductionRole1MigrationSubsystemBootResult reconcile(
        AtomicPersistentStore::ScratchLease &scratch,
        OtaLocalHealth local_health
    ) {
        boot_result = emptyResult();
        boot_result.campaign_present = campaign_present;
        if (cutover.durableRequestPending()) {
            boot_result.mode = current_mode;
            boot_result.campaign_present = true;
            boot_result.transport_status =
                static_cast<uint8_t>(early_journal_status);
            boot_result.transport_stage = static_cast<uint8_t>(early_stage);
            return boot_result;
        }
        if (!receipt_preflight_attempted ||
            !receipt_preflight_complete ||
            !phase12_preflight_attempted) {
            current_mode = ProductionRole1MigrationSubsystemMode::
                RecoveryRequired;
            normal_plane_locked = true;
            boot_result.mode = current_mode;
            return boot_result;
        }
        if (current_mode == ProductionRole1MigrationSubsystemMode::
                RescueValidationWritePreflightRequired ||
            (current_mode == ProductionRole1MigrationSubsystemMode::
                 StickyResumeOnly &&
             sticky_reason == ProductionRole1MigrationStickyReason::
                 RescueValidationWriteRetry)) {
            boot_result.mode = current_mode;
            boot_result.campaign_present = true;
            boot_result.transport_status =
                static_cast<uint8_t>(early_journal_status);
            boot_result.transport_stage = static_cast<uint8_t>(early_stage);
            boot_result.transport_attached = final_transport_attached;
            boot_result.sticky_reason = sticky_reason;
            return boot_result;
        }
        if (!cutover_preflight_attempted || !cutover_preflight_complete ||
            !receipt_preflight_complete ||
            !cutover.ready() ||
            current_mode != ProductionRole1MigrationSubsystemMode::
                Uninitialized ||
            !transport_namespace_ready || boot_working == nullptr ||
            !scratch.valid() ||
            service.get() != nullptr || final_transport_attached) {
            // InvalidState is represented externally as RecoveryRequired; the
            // subsystem enum intentionally has no recoverable-invalid permit.
            current_mode =
                ProductionRole1MigrationSubsystemMode::RecoveryRequired;
            boot_result.mode = current_mode;
            return boot_result;
        }
        if (campaign_present && !checkpoint_ready) {
            current_mode =
                ProductionRole1MigrationSubsystemMode::RecoveryRequired;
            boot_result.mode = current_mode;
            return boot_result;
        }

        Role1BootReconcileWorkingSet &working = *boot_working;
        if (!working.begin()) {
            current_mode =
                ProductionRole1MigrationSubsystemMode::ResourceLimit;
            normal_plane_locked = true;
            boot_result.mode = current_mode;
            return boot_result;
        }
        Role1BootReconcileAttempt working_attempt(working);
        initializeOtaJournalNone(working.ota_record);
        OtaTerminalReceipt *receipt_ptr = nullptr;
        VerifiedOtaTerminalReceipt *proof_ptr = nullptr;
        V5LoadedCapsuleEvidence *capsule_ptr = nullptr;

        bool evidence_ready = true;
        const bool completed_or_consumed = campaign_present &&
            (early_stage == Role1MigrationTransportStage::Completed ||
             early_stage == Role1MigrationTransportStage::Consumed);
        if (completed_or_consumed) {
            const OtaJournalStatus ota_status = ota_journal_store.load(
                protected_store, working.ota_record);
            evidence_ready = ota_status == OtaJournalStatus::Ok &&
                rescue_evidence.begin(
                    ota_journal_store, working.ota_record);
            if (evidence_ready &&
                early_stage == Role1MigrationTransportStage::Completed &&
                working.ota_record.phase ==
                    OtaJournalPhase::RescueParked) {
                evidence_ready = freshTerminalEvidence(
                    scratch, local_health, working.ota_record,
                    working.terminal_receipt,
                    *working.terminal_proof.get(),
                    *working.capsule_evidence.get());
                if (evidence_ready) {
                    receipt_ptr = &working.terminal_receipt;
                    proof_ptr = working.terminal_proof.get();
                    capsule_ptr = working.capsule_evidence.get();
                }
            }
        }
        if (!evidence_ready) {
            current_mode = ota_journal_store.quarantined()
                ? ProductionRole1MigrationSubsystemMode::Quarantined
                : ProductionRole1MigrationSubsystemMode::RecoveryRequired;
            boot_result.mode = current_mode;
            return boot_result;
        }

        Role1ReplayFloorCatchUpCoordinator *catchup =
            working.catchup.emplace(
            transport_blobs, protected_store, protected_store,
            protected_store, protected_store, lifecycle, rescue_evidence,
            state, scratch.data(), scratch.capacity(),
            transport_journal_working, working.core);
        ProductionRole1MigrationConsumedLiveRootVerifier *live_roots =
            working.live_roots.emplace(
            state_store, scratch, protected_store, protected_store,
            protected_store, protected_store, lifecycle, protected_store,
            rescue_evidence, protected_store, state, working.core);
        if (catchup == nullptr || live_roots == nullptr) {
            current_mode =
                ProductionRole1MigrationSubsystemMode::ResourceLimit;
            normal_plane_locked = true;
            boot_result.mode = current_mode;
            return boot_result;
        }
        ProductionRole1MigrationBootReconciler *boot =
            working.boot.emplace(
            transport_journal, transport_blobs, plan_owner, authority,
            protected_store, protected_store, ota_journal_store,
            protected_store, *catchup, *live_roots, scratch.data(),
            scratch.capacity());
        if (boot == nullptr) {
            current_mode =
                ProductionRole1MigrationSubsystemMode::ResourceLimit;
            normal_plane_locked = true;
            boot_result.mode = current_mode;
            return boot_result;
        }
        const ProductionRole1MigrationBootResult result = boot->reconcile(
            working.transport_record,
            working.authority_record,
            working.authority_metadata,
            working.ota_record, receipt_ptr, proof_ptr, capsule_ptr);

        boot_result.boot_status = static_cast<uint8_t>(result.status);
        boot_result.transport_status =
            static_cast<uint8_t>(result.transport_status);
        boot_result.plan_status = static_cast<uint8_t>(result.plan_status);
        boot_result.transport_stage =
            static_cast<uint8_t>(result.transport_stage);
        boot_result.campaign_present =
            result.status != ProductionRole1MigrationBootStatus::NoCampaign;
        campaign_present = boot_result.campaign_present;

        switch (result.status) {
            case ProductionRole1MigrationBootStatus::NoCampaign:
                current_mode =
                    ProductionRole1MigrationSubsystemMode::NoCampaign;
                normal_plane_locked = false;
                sticky_reason = ProductionRole1MigrationStickyReason::None;
                break;
            case ProductionRole1MigrationBootStatus::NormalRuntimeAllowed:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    NormalRuntimeAllowed;
                normal_plane_locked = false;
                sticky_reason = ProductionRole1MigrationStickyReason::None;
                break;
            case ProductionRole1MigrationBootStatus::StickyPreparation:
            case ProductionRole1MigrationBootStatus::StickyMaintenance:
            case ProductionRole1MigrationBootStatus::StickyTransportResume:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    StickyResumeOnly;
                normal_plane_locked = true;
                sticky_reason = ProductionRole1MigrationStickyReason::
                    TransportCampaign;
                break;
            case ProductionRole1MigrationBootStatus::ResourceLimit:
                current_mode =
                    ProductionRole1MigrationSubsystemMode::ResourceLimit;
                normal_plane_locked = true;
                break;
            case ProductionRole1MigrationBootStatus::Quarantined:
                current_mode =
                    ProductionRole1MigrationSubsystemMode::Quarantined;
                normal_plane_locked = true;
                break;
            default:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    RecoveryRequired;
                normal_plane_locked = true;
                break;
        }
        boot_result.mode = current_mode;
        boot_result.sticky_reason = sticky_reason;

        // A non-recovered adapter was already opened before the old verifier.
        // Do not re-open its protected slots or replace that boot-local owner.
        boot_result.mode = current_mode;

        const bool needs_transport =
            current_mode == ProductionRole1MigrationSubsystemMode::
                    StickyResumeOnly ||
            current_mode == ProductionRole1MigrationSubsystemMode::
                    NormalRuntimeAllowed ||
            (current_mode == ProductionRole1MigrationSubsystemMode::
                 NoCampaign &&
             checkpoint_ready);
        if (needs_transport && !constructAndAttachFinalTransport()) {
            current_mode =
                ProductionRole1MigrationSubsystemMode::ResourceLimit;
            normal_plane_locked = true;
            boot_result.mode = current_mode;
            boot_result.transport_attached = false;
            return boot_result;
        }
        if (current_mode == ProductionRole1MigrationSubsystemMode::
                NormalRuntimeAllowed &&
            (!cutover.ready() ||
             !lan.attachRole1CutoverParkingIngress(cutover))) {
            current_mode = ProductionRole1MigrationSubsystemMode::
                ResourceLimit;
            normal_plane_locked = true;
            boot_result.mode = current_mode;
            boot_result.transport_attached = final_transport_attached;
            return boot_result;
        }
        boot_result.transport_attached = final_transport_attached;
        return boot_result;
    }

    bool quiesceAllNormalWriters() {
        normal_plane_locked = true;
        ble.stop();
        application.expire(0);
        const bool zeroized = stopAndZeroizeAllRangingRecords(
            uwb, kPersistentRegistrationCapacity);
        uwb.stop();
        all_normal_writers_quiesced = zeroized && !ble.running() &&
            !uwb.running() && !wifi.provisioningActive();
        return all_normal_writers_quiesced;
    }

    bool enterCutoverParkingBoundary(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &campaign_operation_id
    ) override {
        if (current_mode != ProductionRole1MigrationSubsystemMode::
                NormalRuntimeAllowed ||
            normal_plane_locked || cutover_boundary_latched ||
            reservation_boundary_latched ||
            core::fixedBytesAreZero(campaign_operation_id) ||
            !lan.role1CutoverParkingAuthenticatedBindingLive(binding)) {
            return false;
        }
        // This local latch is set before any fallible radio/LAN operation.
        // Even a partial hardware stop can therefore never reopen a normal
        // writer after the protected request is staged.
        normal_plane_locked = true;
        cutover_boundary_latched = true;
        cutover_runtime_torn_down = false;
        active_binding = binding;
        active_operation = campaign_operation_id;
        current_mode = ProductionRole1MigrationSubsystemMode::
            CutoverParking;
        const bool lan_latched = lan.enterRole1CutoverParkingBoundary(
            binding, campaign_operation_id);
        const bool writers_quiesced = quiesceAllNormalWriters();
        return lan_latched && writers_quiesced;
    }

    bool recoverCutoverParkingBoundary(
        Role1CutoverParkingRecoveryPermit &permit
    ) override {
        if (!early_cutover_recovery_window ||
            current_mode != ProductionRole1MigrationSubsystemMode::
                Uninitialized ||
            !normal_plane_locked || !transport_namespace_ready ||
            !campaign_present ||
            early_journal_status != Role1MigrationTransportStatus::Ok ||
            early_stage != Role1MigrationTransportStage::Consumed ||
            !permit.valid() ||
            core::fixedBytesAreZero(permit.campaignOperationId()) ||
            cutover_boundary_latched || final_transport_attached ||
            service.get() != nullptr || service_port.get() != nullptr ||
            transport.get() != nullptr || lan.running() || ble.running() ||
            uwb.running() || wifi.connected() ||
            wifi.provisioningActive()) {
            return false;
        }
        // The adapter owns the non-copyable permit and consumes it immediately
        // after this call.  It was minted only from fresh dual-slot request,
        // physical Consumed transport and canonical v4 media observations.
        normal_plane_locked = true;
        cutover_boundary_latched = true;
        cutover_runtime_torn_down = false;
        active_operation = permit.campaignOperationId();
        current_mode = ProductionRole1MigrationSubsystemMode::
            CutoverParking;
        const bool writers_quiesced = quiesceAllNormalWriters();
        application.reset();
        cutover_runtime_torn_down = writers_quiesced && !lan.running() &&
            !ble.running() && !uwb.running() && !wifi.connected() &&
            !wifi.provisioningActive();
        return cutover_runtime_torn_down;
    }

    bool cutoverParkingBoundaryLatched() const override {
        return cutover_boundary_latched && normal_plane_locked;
    }

    bool cutoverParkingRuntimeTornDown() const override {
        return cutover_boundary_latched && normal_plane_locked &&
            cutover_runtime_torn_down && all_normal_writers_quiesced &&
            !final_transport_attached && service.get() == nullptr &&
            service_port.get() == nullptr && transport.get() == nullptr &&
            !lan.running() && !ble.running() && !uwb.running() &&
            !wifi.connected() && !wifi.provisioningActive();
    }

    bool prepareCutoverParkingRuntime() {
        if (!cutover_boundary_latched ||
            !cutover.durableRequestPending()) {
            return false;
        }
        if (cutoverParkingRuntimeTornDown()) return true;

        const bool writers_quiesced = quiesceAllNormalWriters();
        lan.stop();
        bool detached = true;
        bool released = true;
        if (final_transport_attached) {
            detached = lan.detachRole1MigrationTransportForCutover();
            if (detached) {
                destroyFinalTransport();
                boot_result.transport_attached = false;
                released = lan.releaseRole1CutoverParkingResources();
            } else {
                released = false;
            }
        }
        application.reset();
        wifi.shutdown();
        cutover_runtime_torn_down = writers_quiesced && detached &&
            released && !lan.running() && !ble.running() &&
            !uwb.running() && !wifi.connected() &&
            !wifi.provisioningActive();
        if (!cutover_runtime_torn_down) {
            // The protected request already exists.  A teardown allocation or
            // ownership failure cannot fall back to normal runtime; reboot is
            // the only recovery path after the synchronous PII scrub below.
            cutover_teardown_restart_required = true;
        }
        return cutoverParkingRuntimeTornDown();
    }

    bool advanceCutoverParking(
        AtomicPersistentStore::ScratchLease &scratch
    ) {
        if (!scratch.valid() || !cutover.cutoverAdvanceRequired() ||
            !cutoverParkingRuntimeTornDown()) {
            return false;
        }
        const Role1CutoverParkingStatus status = cutover.advanceOne(scratch);
        switch (status) {
            case Role1CutoverParkingStatus::PeerReplicationRequired:
            case Role1CutoverParkingStatus::AuthorityPeersArmed:
            case Role1CutoverParkingStatus::LegacyForbiddenCommitted:
            case Role1CutoverParkingStatus::ParkingTransactionCommitted:
            case Role1CutoverParkingStatus::BootSelectionJournalCommitted:
            case Role1CutoverParkingStatus::BootSelectionApplied:
            case Role1CutoverParkingStatus::BootSelectionAlreadyApplied:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    CutoverParking;
                return true;
            case Role1CutoverParkingStatus::Quarantined:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    Quarantined;
                return false;
            case Role1CutoverParkingStatus::InvalidArgument:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    ResourceLimit;
                return false;
            default:
                current_mode = ProductionRole1MigrationSubsystemMode::
                    RecoveryRequired;
                return false;
        }
    }

    bool normalAuthenticatedBindingLive(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const override {
        return current_mode ==
                ProductionRole1MigrationSubsystemMode::NoCampaign &&
            !normal_plane_locked && !reservation_boundary_latched &&
            !wifi.provisioningActive() &&
            lan.role1MigrationNormalAuthenticatedBindingLive(binding);
    }

    bool enterV4ReservationBoundary(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) override {
        if (!normalAuthenticatedBindingLive(binding) ||
            core::fixedBytesAreZero(operation_id)) {
            return false;
        }
        // Latch the main-loop gate before touching any individual writer.  A
        // partial quiesce or LAN-latch failure therefore still cannot restart a
        // normal writer after the durable PreFreezeIntent exists.
        normal_plane_locked = true;
        reservation_boundary_latched = true;
        active_binding = binding;
        active_operation = operation_id;
        const bool lan_latched =
            lan.enterRole1MigrationV4ReservationBoundary(
                binding, operation_id);
        const bool quiesced = quiesceAllNormalWriters();
        return lan_latched && quiesced;
    }

    bool bindStickyAuthenticatedSession(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) override {
        if (current_mode != ProductionRole1MigrationSubsystemMode::
                StickyResumeOnly ||
            !normal_plane_locked || !all_normal_writers_quiesced ||
            core::fixedBytesAreZero(operation_id)) {
            return false;
        }
        const bool bound = lan.bindStickyRole1MigrationSession(
            binding, operation_id);
        if (bound) {
            active_binding = binding;
            active_operation = operation_id;
            reservation_boundary_latched = true;
        }
        return bound;
    }

    bool bindStickyAuthenticatedTransportAttempt(
        const Role1MigrationTransportRecord &record,
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id,
        uint64_t authenticated_hello_sequence
    ) override {
        const bool common = current_mode ==
                ProductionRole1MigrationSubsystemMode::StickyResumeOnly &&
            normal_plane_locked && all_normal_writers_quiesced &&
            final_transport_attached &&
            campaignEqualBinding(binding, active_binding) &&
            core::fixedBytesEqual(operation_id, active_operation);
        if (!common) return false;
        if (sticky_reason != ProductionRole1MigrationStickyReason::
                RescueValidationWriteRetry) {
            return true;
        }

        const bool exact = phase12_authorization_outstanding &&
            phase12_authorized && phase12_guard != nullptr &&
            !phase12_transport_attempt_bound &&
            core::fixedBytesEqual(
                record.campaign.board_id, binding.board_id) &&
            role1MigrationFreshAttemptTransitionExact(
                phase12_transport_snapshot, record, operation_id,
                binding.session_serial, authenticated_hello_sequence,
                phase12_transport_attempt_snapshot,
                phase12_transport_compare_workspace,
                sizeof(phase12_transport_compare_workspace));
        if (exact) {
            phase12_transport_attempt_bound = true;
            return true;
        }

        // A failed post-auth transition is one-shot: invalidate the exact
        // object already attached to the plan owner before the service enters
        // restart-only shutdown.
        phase12_boot_authorization.clear();
        phase12_authorization_outstanding = false;
        phase12_authorized = false;
        phase12_transport_attempt_bound = false;
        CryptoProvider::secureZero(
            &phase12_transport_attempt_snapshot,
            sizeof(phase12_transport_attempt_snapshot));
        return false;
    }

    bool rejectStickyAuthenticatedTransportAttempt() override {
        if (sticky_reason != ProductionRole1MigrationStickyReason::
                RescueValidationWriteRetry) {
            return false;
        }
        const bool burned = phase12_authorization_outstanding ||
            phase12_authorized || phase12_transport_attempt_bound ||
            phase12_boot_authorization.valid();
        phase12_boot_authorization.clear();
        phase12_authorization_outstanding = false;
        phase12_authorized = false;
        phase12_transport_attempt_bound = false;
        CryptoProvider::secureZero(
            &phase12_transport_attempt_snapshot,
            sizeof(phase12_transport_attempt_snapshot));
        return burned;
    }

    bool stickyPreFreezeRecoveryBoundaryLive(
        const Role1MigrationTransportPreFreezeIntent &intent
    ) const override {
        Impl *self = const_cast<Impl *>(this);
        if (!early_recovery_window ||
            early_recovery_boundary_consumed || lan.running() ||
            ble.running() || uwb.running() || wifi.connected() ||
            wifi.provisioningActive() ||
            state.storage_generation == 0 ||
            (state.storage_generation !=
                 intent.expected_old_v4_generation &&
             state.storage_generation != intent.expected_frozen_campaign.
                 frozen_v4_generation)) {
            return false;
        }
        // Consume this early-boot seam even on a failed media comparison.  It
        // cannot become a reusable boolean after a later store mutation.
        self->early_recovery_boundary_consumed = true;
        if (self->boot_working == nullptr) return false;
        Role1BootReconcileWorkingSet &working = *self->boot_working;
        if (working.active || !working.core.idle()) return false;
        working.clearPreFreezeEvidence();
        AtomicRole1MigrationTransportJournal *verifier =
            working.pre_freeze_verifier.emplace(
                self->transport_journal_working);
        if (verifier == nullptr) return false;
        const Role1MigrationTransportStatus loaded = verifier->load(
                self->transport_blobs, working.pre_freeze_record,
                working.pre_freeze_decision);
        const bool exact = loaded == Role1MigrationTransportStatus::Ok &&
            working.pre_freeze_record.stage ==
                Role1MigrationTransportStage::PreFreezeIntent &&
            working.pre_freeze_decision.mode ==
                Role1MigrationTransportBootMode::StickyPreparation &&
            verifier->currentPreFreezeIntent(
                working.pre_freeze_intent) ==
                Role1MigrationTransportStatus::Ok &&
            preFreezeIntentEqual(intent, working.pre_freeze_intent);
        working.clearPreFreezeEvidence();
        return exact;
    }

    bool freezeAllNormalWriters(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) override {
        if (!normal_plane_locked ||
            !core::fixedBytesEqual(active_operation, operation_id) ||
            !campaignEqualBinding(binding, active_binding)) {
            return false;
        }
        const bool quiesced = quiesceAllNormalWriters();
        return quiesced && lan.freezeRole1MigrationNormalLanWriter(
            binding, operation_id);
    }

    static bool campaignEqualBinding(
        const Role1MigrationAuthenticatedSessionBinding &left,
        const Role1MigrationAuthenticatedSessionBinding &right
    ) {
        return core::fixedBytesEqual(left.board_id, right.board_id) &&
            core::fixedBytesEqual(left.pairing_credential_id,
                                  right.pairing_credential_id) &&
            left.credential_key_id == right.credential_key_id &&
            left.credential_epoch == right.credential_epoch &&
            left.session_serial == right.session_serial &&
            core::fixedBytesEqual(left.session_nonce, right.session_nonce);
    }

    bool frozenSessionLive(
        const Role1MigrationAuthenticatedSessionBinding &binding,
        const core::RequestId &operation_id
    ) const override {
        return normal_plane_locked && all_normal_writers_quiesced &&
            !ble.running() && !uwb.running() &&
            campaignEqualBinding(binding, active_binding) &&
            core::fixedBytesEqual(operation_id, active_operation) &&
            lan.revalidateRole1MigrationLanSession(binding, operation_id);
    }

    void finishFrozenSession(
        const core::RequestId &operation_id,
        bool keep_frozen
    ) override {
        if (!core::fixedBytesEqual(operation_id, active_operation)) return;
        // Every call reaching this composite seam follows a durable transport
        // intent or sticky campaign.  It must never reopen normal writers in
        // this boot, even when an inner continuation reports a reversible
        // failure for its own local resources.
        lan.finishRole1MigrationLanSession(operation_id, true);
        normal_plane_locked = true;
        reservation_boundary_latched = true;
        all_normal_writers_quiesced =
            all_normal_writers_quiesced || keep_frozen;
    }

    bool observeFrozenLocalHealth(
        const core::RequestId &operation_id,
        OtaLocalHealth &health
    ) override {
        health = OtaLocalHealth::Failed;
        if (!normal_plane_locked || !all_normal_writers_quiesced ||
            !core::fixedBytesEqual(operation_id, active_operation) ||
            !lan.revalidateRole1MigrationLanSession(
                active_binding, operation_id) ||
            ble.running() || uwb.running() || wifi.provisioningActive()) {
            return false;
        }
        const OfflineSecurityProbeReport security =
            platformProbeOfflineSecurity(protected_store.status(), state);
        if (!security.passed()) return false;
        health = OtaLocalHealth::Passed;
        return true;
    }

    bool randomUuid(core::RequestId &output) override {
        return makeRandomUuid(output);
    }

    uint64_t trustedEpochMilliseconds() const override {
        return epoch_clock.nowEpochMs();
    }

    bool consumePhase12BootAuthorization(
        const void *guard_identity,
        uint64_t authorization_serial,
        uint64_t boot_session_nonce,
        uint64_t journal_observation_serial,
        uint64_t journal_generation,
        const uint8_t transaction_digest[32]
    ) {
        const bool working_acquired = phase12_consume_working.begin();
        OtaBootObservation &current_observation =
            phase12_consume_working.terminal_observation;
        bool exact = working_acquired && phase12_authorization_outstanding &&
            phase12_authorized && phase12_guard != nullptr &&
            phase12_transport_attempt_bound &&
            guard_identity == static_cast<const void *>(phase12_guard) &&
            authorization_serial != 0 &&
            authorization_serial == phase12_authorization_serial &&
            journal_observation_serial != 0 &&
            journal_observation_serial ==
                phase12_guard_observation_serial &&
            ota_journal_store.observationSerial() >
                journal_observation_serial &&
            journal_generation == phase12_ota_snapshot.generation &&
            bytesEqual(transaction_digest,
                       phase12_ota_snapshot.transaction.
                           transaction_digest, 32) &&
            phase12_guard->rescueValidationWriteReady() &&
            !phase12_guard->healthy() &&
            !phase12_guard->maintenanceReady() &&
            !phase12_guard->faulted() &&
            role1OtaJournalSnapshotsExact(
                phase12_guard->journal(), phase12_ota_snapshot,
                phase12_ota_compare_workspace,
                sizeof(phase12_ota_compare_workspace)) &&
            phase12_guard->terminalObservation(current_observation) &&
            current_observation.current_boot_session_nonce ==
                boot_session_nonce &&
            current_observation.current_boot_session_nonce ==
                phase12_guard_boot_nonce;
        if (exact) {
            const OtaJournalStatus ota_status = ota_journal_store.load(
                protected_store, phase12_consume_working.ota_record);
            const Role1MigrationTransportStatus transport_status =
                transport_observer.observe(
                    transport_blobs,
                    phase12_consume_working.transport_record,
                    phase12_consume_working.transport_decision);
            exact = ota_status == OtaJournalStatus::Ok &&
                role1OtaJournalSnapshotsExact(
                    phase12_consume_working.ota_record,
                    phase12_ota_snapshot,
                    phase12_ota_compare_workspace,
                    sizeof(phase12_ota_compare_workspace)) &&
                transport_status == Role1MigrationTransportStatus::Ok &&
                role1MigrationTransportSnapshotsExact(
                    phase12_consume_working.transport_record,
                    phase12_transport_attempt_snapshot,
                    phase12_transport_compare_workspace,
                    sizeof(phase12_transport_compare_workspace));
        }
        // This callback is one-shot on both success and failure.  The opaque
        // authorization object is also cleared by its caller, so no stale
        // guard or cross-owner attempt can be retried in the same boot.
        phase12_authorization_outstanding = false;
        phase12_authorized = false;
        phase12_transport_attempt_bound = false;
        phase12_authorization_serial = 0;
        CryptoProvider::secureZero(
            &phase12_transport_attempt_snapshot,
            sizeof(phase12_transport_attempt_snapshot));
        if (working_acquired) phase12_consume_working.finish();
        const bool guard_released = releasePhase12Guard();
        if (!exact || !guard_released) early_restart_required = true;
        return exact && guard_released;
    }

    bool startStickyLan() {
        if (current_mode != ProductionRole1MigrationSubsystemMode::
                StickyResumeOnly ||
            !final_transport_attached || !normal_plane_locked ||
            wifi.provisioningActive() || !wifi.storedStaOnly() ||
            !wifi.connected() || epoch_clock.nowEpochMs() == 0) {
            return false;
        }
        if (!all_normal_writers_quiesced &&
            !quiesceAllNormalWriters()) {
            return false;
        }
        if (!lan.running()) {
            sticky_listener_started = lan.beginStickyRole1Migration(
                state, state_store, protected_store);
        }
        return sticky_listener_started && lan.running();
    }

    bool safeRestart() {
        normal_plane_locked = true;
        const bool writers_quiesced = quiesceAllNormalWriters();
        lan.stop();
        ProductionRole1MigrationLanTransport *transport_value =
            transport.get();
        bool transport_scrubbed = true;
        if (transport_value != nullptr &&
            transport_value->frozenShutdownRequired()) {
            transport_scrubbed = transport_value->
                confirmFrozenTransportShutdownAndPiiScrub();
        }
        application.reset();
        wifi.shutdown();
        const bool restart_authorized = early_restart_required ||
            cutover.uncertainRestartRequested() ||
            cutover.restartRequested() ||
            cutover_teardown_restart_required ||
            (transport_value != nullptr &&
             transport_value->restartRequested());
        // A durable restart request is necessary but not sufficient.  Never
        // reboot through a failed RF emergency-stop acknowledgement or while
        // any listener/radio/provisioning plane remains live; that would turn
        // a best-effort scrub into an authorization boundary.
        return restart_authorized && writers_quiesced &&
            transport_scrubbed && !lan.running() && !ble.running() &&
            !uwb.running() && !wifi.connected() &&
            !wifi.provisioningActive();
    }
};

bool ProductionRole1MigrationSubsystem::releaseRescueValidationBootGuard(
    ProductionOtaBootGuard &guard
) {
    const ProductionOtaBootGuardReleaseStatus status =
        guard.releaseAfterRescueValidationWriteAuthorizationConsumed();
    return status == ProductionOtaBootGuardReleaseStatus::Released ||
        status == ProductionOtaBootGuardReleaseStatus::AlreadyReleased;
}

ProductionRole1MigrationSubsystem::ProductionRole1MigrationSubsystem()
    : impl_(nullptr) {}

ProductionRole1MigrationSubsystem::~ProductionRole1MigrationSubsystem() {
    if (impl_ == nullptr) return;
    impl_->~Impl();
    CryptoProvider::secureZero(impl_, sizeof(*impl_));
    heap_caps_free(impl_);
    impl_ = nullptr;
}

bool ProductionRole1MigrationSubsystem::beginEarly(
    PersistentState &state,
    AtomicPersistentStore &state_store,
    EspProtectedNvsStore &protected_store,
    AtomicOtaJournalStore &ota_journal_store,
    ProductionLanBridge &lan,
    BoardBleApplication &application,
    ProductionBleGattServer &ble,
    ProductionUwbRadio &uwb,
    ProductionEpochClock &epoch_clock,
    WifiProvisioningRecovery &wifi
) {
    if (impl_ != nullptr) return false;
    static_assert(sizeof(Role1BootReconcileWorkingSet) == 21920U,
                  "Role-1 boot working-set size changed");
    static_assert(alignof(Role1BootReconcileWorkingSet) == 8U,
                  "Role-1 boot working-set alignment changed");
    static_assert(sizeof(Impl) == 58384U,
                  "Role-1 subsystem owner size changed");
    static_assert(alignof(Impl) == 8U,
                  "Role-1 subsystem owner alignment changed");
    void *boot_storage = heap_caps_aligned_alloc(
        alignof(Role1BootReconcileWorkingSet),
        sizeof(Role1BootReconcileWorkingSet),
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (boot_storage == nullptr) return false;
    Role1BootReconcileWorkingSet *boot_working =
        new (boot_storage) Role1BootReconcileWorkingSet();
    void *storage = heap_caps_aligned_alloc(
        alignof(Impl),
        sizeof(Impl), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (storage == nullptr) {
        boot_working->~Role1BootReconcileWorkingSet();
        CryptoProvider::secureZero(boot_working, sizeof(*boot_working));
        heap_caps_free(boot_working);
        return false;
    }
    impl_ = new (storage) Impl(
        state, state_store, protected_store, ota_journal_store, lan,
        application, ble, uwb, epoch_clock, wifi, *boot_working);
    if (!impl_->beginNamespacesAndPlatform() ||
        !impl_->runEarlyTransportRecovery()) {
        return false;
    }
    return true;
}

bool ProductionRole1MigrationSubsystem::preflightCutoverRecovery(
    AtomicPersistentStore::ScratchLease &scratch
) {
    return impl_ != nullptr && impl_->preflightCutoverRecovery(scratch);
}

bool ProductionRole1MigrationSubsystem::
preflightMaintenanceReceiptRecovery() {
    return impl_ != nullptr &&
        impl_->preflightMaintenanceReceiptRecovery();
}

bool ProductionRole1MigrationSubsystem::
preflightRescueValidationWriteRecovery(
    AtomicPersistentStore::ScratchLease &scratch
) {
    return impl_ != nullptr &&
        impl_->preflightRescueValidationWriteRecovery(scratch);
}

bool ProductionRole1MigrationSubsystem::
rescueValidationWritePreflightRequired() const {
    return impl_ != nullptr && impl_->phase12_candidate &&
        impl_->current_mode == ProductionRole1MigrationSubsystemMode::
            RescueValidationWritePreflightRequired;
}

bool ProductionRole1MigrationSubsystem::
authorizeRescueValidationWriteRetry(
    ProductionOtaBootGuard &guard
) {
    if (impl_ == nullptr || impl_->phase12_authorization_attempted ||
        !impl_->phase12_candidate ||
        impl_->current_mode != ProductionRole1MigrationSubsystemMode::
            RescueValidationWritePreflightRequired ||
        !impl_->normal_plane_locked || impl_->final_transport_attached ||
        impl_->service.get() != nullptr ||
        impl_->service_port.get() != nullptr ||
        impl_->transport.get() != nullptr || impl_->lan.running() ||
        impl_->ble.running() || impl_->uwb.running() ||
        impl_->wifi.connected() || impl_->wifi.provisioningActive()) {
        return false;
    }
    impl_->phase12_authorization_attempted = true;

    const uint64_t guard_observation_serial =
        impl_->ota_journal_store.observationSerial();
    const bool working_acquired = impl_->phase12_consume_working.begin();
    Role1Phase12ConsumeAttempt working_attempt(
        impl_->phase12_consume_working, working_acquired);
    OtaBootObservation &observation =
        impl_->phase12_consume_working.terminal_observation;
    bool exact = working_acquired && guard.rescueValidationWriteReady() &&
        !guard.healthy() && !guard.maintenanceReady() && !guard.faulted() &&
        role1OtaJournalSnapshotsExact(
            guard.journal(), impl_->phase12_ota_snapshot,
            impl_->phase12_ota_compare_workspace,
            sizeof(impl_->phase12_ota_compare_workspace)) &&
        guard.terminalObservation(observation) &&
        observation.current_boot_session_nonce != 0 &&
        guard_observation_serial != 0 &&
        guard_observation_serial >
            impl_->phase12_preflight_observation_serial;

    if (exact) {
        const Role1MigrationTransportStatus status =
            impl_->transport_journal.load(
                impl_->transport_blobs,
                impl_->phase12_consume_working.transport_record,
                impl_->phase12_consume_working.transport_decision);
        exact = status == Role1MigrationTransportStatus::Ok &&
            role1MigrationTransportSnapshotsExact(
                impl_->phase12_consume_working.transport_record,
                impl_->phase12_transport_snapshot,
                impl_->phase12_transport_compare_workspace,
                sizeof(impl_->phase12_transport_compare_workspace));
    }

    if (exact && impl_->phase12_authorization_serial != UINT64_MAX) {
        ++impl_->phase12_authorization_serial;
        if (impl_->phase12_authorization_serial == 0) exact = false;
    } else {
        exact = false;
    }
    if (exact) {
        CryptoProvider::secureZero(
            &impl_->phase12_transport_attempt_snapshot,
            sizeof(impl_->phase12_transport_attempt_snapshot));
        impl_->phase12_transport_attempt_bound = false;
        impl_->phase12_guard = &guard;
        impl_->phase12_guard_observation_serial = guard_observation_serial;
        impl_->phase12_guard_boot_nonce =
            observation.current_boot_session_nonce;
        impl_->phase12_authorization_outstanding = true;
        impl_->phase12_authorized = true;
        exact = impl_->phase12_boot_authorization.seal(
            *this, guard, impl_->plan_owner,
            impl_->plan_owner.coordinator_, impl_->ota_journal_store,
            impl_->protected_store, impl_->phase12_authorization_serial,
            guard_observation_serial,
            impl_->phase12_transport_snapshot,
            impl_->phase12_ota_snapshot, observation);
    }

    if (exact) exact = impl_->constructAndAttachFinalTransport();
    if (exact) {
        exact = impl_->plan_owner.
            attachRescueValidationBootRetryAuthorization(
                impl_->phase12_boot_authorization);
    }
    if (!exact) {
        impl_->phase12_boot_authorization.clear();
        impl_->phase12_authorization_outstanding = false;
        impl_->phase12_authorized = false;
        impl_->phase12_transport_attempt_bound = false;
        impl_->phase12_guard = nullptr;
        impl_->phase12_guard_observation_serial = 0;
        impl_->phase12_guard_boot_nonce = 0;
        impl_->destroyFinalTransport();
        impl_->current_mode = ProductionRole1MigrationSubsystemMode::
            RecoveryRequired;
        impl_->normal_plane_locked = true;
        impl_->boot_result.mode = impl_->current_mode;
        impl_->boot_result.transport_attached = false;
        return false;
    }

    impl_->phase12_candidate = false;
    impl_->current_mode = ProductionRole1MigrationSubsystemMode::
        StickyResumeOnly;
    impl_->sticky_reason = ProductionRole1MigrationStickyReason::
        RescueValidationWriteRetry;
    impl_->boot_result.mode = impl_->current_mode;
    impl_->boot_result.campaign_present = true;
    impl_->boot_result.transport_attached = true;
    impl_->boot_result.sticky_reason = impl_->sticky_reason;
    return true;
}

bool ProductionRole1MigrationSubsystem::
releaseBootWorkingSetBeforeNetwork() {
    return impl_ != nullptr &&
        impl_->releaseBootWorkingSetBeforeNetwork();
}

ProductionRole1MigrationSubsystemBootResult
ProductionRole1MigrationSubsystem::reconcileBoot(
    AtomicPersistentStore::ScratchLease &scratch,
    OtaLocalHealth local_health
) {
    if (impl_ == nullptr) return emptyResult();
    return impl_->reconcile(scratch, local_health);
}

bool ProductionRole1MigrationSubsystem::normalRuntimeEligible() const {
    if (impl_ == nullptr) return false;
    return impl_->receipt_preflight_complete &&
        !impl_->cutover_boundary_latched &&
        !impl_->cutover.durableRequestPending() &&
        (impl_->current_mode ==
             ProductionRole1MigrationSubsystemMode::NoCampaign ||
         impl_->current_mode == ProductionRole1MigrationSubsystemMode::
             NormalRuntimeAllowed);
}

bool ProductionRole1MigrationSubsystem::stickyResumeRequired() const {
    return impl_ != nullptr && impl_->current_mode ==
        ProductionRole1MigrationSubsystemMode::StickyResumeOnly;
}

ProductionRole1MigrationStickyReason
ProductionRole1MigrationSubsystem::stickyReason() const {
    return impl_ == nullptr
        ? ProductionRole1MigrationStickyReason::None
        : impl_->sticky_reason;
}

bool ProductionRole1MigrationSubsystem::campaignPresent() const {
    return impl_ != nullptr && impl_->campaign_present;
}

bool ProductionRole1MigrationSubsystem::normalWritersPermanentlyLatched()
    const {
    return impl_ == nullptr || impl_->normal_plane_locked;
}

bool ProductionRole1MigrationSubsystem::
cutoverParkingMaintenanceRequired() const {
    return impl_ != nullptr && impl_->cutover_boundary_latched &&
        impl_->cutover.durableRequestPending();
}

bool ProductionRole1MigrationSubsystem::
cutoverParkingAdvanceRequired() const {
    return impl_ != nullptr && impl_->cutover_boundary_latched &&
        impl_->cutover.cutoverAdvanceRequired();
}

bool ProductionRole1MigrationSubsystem::prepareCutoverParkingAdvance() {
    return impl_ != nullptr && impl_->prepareCutoverParkingRuntime();
}

bool ProductionRole1MigrationSubsystem::advanceCutoverParking(
    AtomicPersistentStore::ScratchLease &scratch
) {
    return impl_ != nullptr && impl_->advanceCutoverParking(scratch);
}

bool ProductionRole1MigrationSubsystem::beginStickyLan() {
    return impl_ != nullptr && impl_->startStickyLan();
}

bool ProductionRole1MigrationSubsystem::restartRequested() const {
    if (impl_ == nullptr) return false;
    const ProductionRole1MigrationLanTransport *transport =
        impl_->transport.get();
    return impl_->early_restart_required ||
        impl_->cutover.uncertainRestartRequested() ||
        impl_->cutover.restartRequested() ||
        impl_->cutover_teardown_restart_required ||
        impl_->lan.role1MigrationRestartRequested() ||
        (transport != nullptr && transport->restartRequested());
}

bool ProductionRole1MigrationSubsystem::prepareSafeRestart() {
    return impl_ != nullptr && impl_->safeRestart();
}

bool ProductionRole1MigrationSubsystem::
consumeRescueValidationBootRetryAuthorization(
    const void *guard_identity,
    uint64_t authorization_serial,
    uint64_t boot_session_nonce,
    uint64_t journal_observation_serial,
    uint64_t journal_generation,
    const uint8_t transaction_digest[32]
) {
    return impl_ != nullptr && impl_->consumePhase12BootAuthorization(
        guard_identity, authorization_serial, boot_session_nonce,
        journal_observation_serial, journal_generation,
        transaction_digest);
}

ProductionRole1MigrationSubsystemMode
ProductionRole1MigrationSubsystem::mode() const {
    return impl_ == nullptr
        ? ProductionRole1MigrationSubsystemMode::Uninitialized
        : impl_->current_mode;
}

const ProductionRole1MigrationSubsystemBootResult &
ProductionRole1MigrationSubsystem::bootResult() const {
    static const ProductionRole1MigrationSubsystemBootResult empty =
        emptyResult();
    return impl_ == nullptr ? empty : impl_->boot_result;
}

} // namespace production
} // namespace rangelink

#endif
