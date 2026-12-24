#include <Arduino.h>
#include <atomic>
#if defined(RANGELINK_INTEGRATION)
#include "rangelink_production/failure_journal.h"
#endif

#if !defined(RANGELINK_PRODUCTION)
#error "production_main.cpp may only be built in the rangelink_production environment"
#endif
#if defined(RANGELINK_INTEGRATION) && RANGELINK_OTA_IMAGE_ROLE != 1
#error "the reversible integration image is role-1 only"
#endif

#if !defined(CONFIG_ARDUINO_LOOP_STACK_SIZE)
#error "production firmware requires the compiled Arduino loop stack contract"
#endif
static_assert(CONFIG_ARDUINO_LOOP_STACK_SIZE == 16384,
              "production loopTask must be compiled with a 16384-byte stack");

// Arduino's framework definition is weak.  This strong, project-owned symbol
// makes the linked loopTask creation consume the exact audited value even if a
// future framework changes its fallback default.  Its source/action/object are
// part of the sealed production stack evidence.  Pin this tiny authority to
// the size-optimized literal form even when the surrounding Arduino build
// injects a later -Og; the final-ELF gate decodes this exact Xtensa body and
// derives the returned 16384 instead of trusting a source-level constant.
__attribute__((noinline, used, optimize("Os")))
size_t getArduinoLoopTaskStackSize() { return 16384U; }

#include "rangelink_production/platform_security.h"

#if RANGELINK_OTA_IMAGE_ROLE == 2
#include <new>
#include <utility>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/platform_clock.h"
#include "rangelink_production/platform_migration.h"
#include "rangelink_production/platform_ota.h"
#include "rangelink_production/platform_rescue_service.h"
#include "rangelink_production/platform_wifi.h"
#include "rangelink_production/physical_button.h"
#include "rangelink_production/signed_ota.h"
#elif RANGELINK_OTA_IMAGE_ROLE == 1
#include <esp_heap_caps.h>
#include <esp_system.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/ble_application.h"
#include "rangelink_production/pairing.h"
#include "rangelink_production/platform_ble.h"
#include "rangelink_production/platform_clock.h"
#include "rangelink_production/platform_lan.h"
#include "rangelink_production/platform_migration.h"
#include "rangelink_production/platform_ota.h"
#include "rangelink_production/platform_role1_migration_subsystem.h"
#include "rangelink_production/platform_uwb.h"
#include "rangelink_production/platform_wifi.h"
#include "rangelink_production/physical_button.h"
#include "rangelink_production/presence_policy.h"
#include "rangelink_production/signed_ota.h"
#elif RANGELINK_OTA_IMAGE_ROLE == 3
#include "rangelink_production/platform_v5_operational_owner.h"
#else
#error "unsupported RANGELINK_OTA_IMAGE_ROLE"
#endif

namespace {

#if defined(RANGELINK_INTEGRATION)
// Capture only scalar allocation metadata. The allocator hook must not print,
// allocate, or inspect the heap; the loop owner reports it after allocation.
std::atomic<unsigned> allocation_failure_state{0};
size_t allocation_failure_bytes = 0;
uint32_t allocation_failure_caps = 0;

void captureAllocationFailure(size_t bytes, uint32_t caps, const char *) {
    unsigned empty = 0;
    if (!allocation_failure_state.compare_exchange_strong(
            empty, 1, std::memory_order_acquire)) return;
    allocation_failure_bytes = bytes;
    allocation_failure_caps = caps;
    rangelink::production::diagnostic::allocationFailure(
        static_cast<uint32_t>(bytes), caps);
    allocation_failure_state.store(2, std::memory_order_release);
}

void reportAllocationFailure() {
    if (allocation_failure_state.load(std::memory_order_acquire) != 2) return;
    const size_t bytes = allocation_failure_bytes;
    const uint32_t caps = allocation_failure_caps;
    allocation_failure_state.store(0, std::memory_order_release);
    Serial.printf("[RANGELINK][INTEGRATION] allocation failed bytes=%u caps=%u free=%u largest=%u\n",
        static_cast<unsigned>(bytes), static_cast<unsigned>(caps),
        static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
        static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
}
#endif

using namespace rangelink::production;

constexpr uint8_t kPhysicalProvisioningButtonPin = 0;
constexpr uint64_t kPhysicalWindowMs = 120000;
#if RANGELINK_OTA_IMAGE_ROLE == 2
constexpr uint64_t kRescueStaAssociationTimeoutMs = 60000;
#endif

enum class RuntimeGate : uint8_t {
    Booting = 0,
    HardwareSecurityUnavailable = 1,
    FactoryBundleMissing = 2,
    ProtectedStateCorrupt = 3,
    ExternalCredentialMissing = 4,
    WifiProvisioningRequired = 5,
    WifiConnecting = 6,
    ClockSynchronizing = 7,
    BleStarting = 8,
    UwbStarting = 9,
    LanStarting = 10,
    OtaRecovery = 11,
    // `12` is an externally consumed factory/support contract.  New states
    // must never be inserted ahead of it or silently renumber the wire log.
    NetworkReady = 12,
    OfflineHealthFailed = 13,
    MaintenanceOnlyImage = 14,
    MigrationMaintenance = 15,
    OperationalRuntimeUnavailable = 16,
    FactoryIdentityRejected = 17,
    ControllerAuthorityRejected = 18,
    OwnerRecoveryRejected = 19,
    OwnerRecoveryWindow = 20,
    TlsIdentityRejected = 21,
    IntegrationReady = 22,
};

static_assert(static_cast<uint8_t>(RuntimeGate::NetworkReady) == 12,
              "factory/support gate=12 contract changed");
static_assert(static_cast<uint8_t>(RuntimeGate::OfflineHealthFailed) == 13,
              "offline-health gate contract changed");
static_assert(static_cast<uint8_t>(RuntimeGate::MaintenanceOnlyImage) == 14,
              "maintenance-only gate contract changed");
static_assert(static_cast<uint8_t>(RuntimeGate::MigrationMaintenance) == 15,
              "migration-maintenance gate contract changed");
static_assert(
    static_cast<uint8_t>(RuntimeGate::OperationalRuntimeUnavailable) == 16,
    "operational-runtime-unavailable gate contract changed");
static_assert(
    static_cast<uint8_t>(RuntimeGate::FactoryIdentityRejected) == 17,
    "factory-identity-rejected gate contract changed");
static_assert(
    static_cast<uint8_t>(RuntimeGate::ControllerAuthorityRejected) == 18,
    "controller-authority-rejected gate contract changed");
static_assert(
    static_cast<uint8_t>(RuntimeGate::OwnerRecoveryRejected) == 19,
    "owner-recovery-rejected gate contract changed");
static_assert(
    static_cast<uint8_t>(RuntimeGate::OwnerRecoveryWindow) == 20,
    "owner-recovery-window gate contract changed");
static_assert(
    static_cast<uint8_t>(RuntimeGate::TlsIdentityRejected) == 21,
    "TLS-identity-rejected gate contract changed");
static_assert(
    static_cast<uint8_t>(RuntimeGate::IntegrationReady) == 22,
    "integration-only gate contract changed");

#if RANGELINK_OTA_IMAGE_ROLE == 1 || RANGELINK_OTA_IMAGE_ROLE == 2
EspProtectedNvsStore protected_store;
AtomicOtaJournalStore ota_journal_store;
// Credential-bearing state and its codec scratch stay in internal DRAM.  The
// original ESP32 does not provide a confidentiality boundary for external
// PSRAM, so neither object may be moved there to satisfy a memory target.
AtomicPersistentStore protected_state_store;
#if RANGELINK_OTA_IMAGE_ROLE == 1
constexpr size_t kIdentityLifecycleWorkspaceBytes =
    kOwnerRecoveryRuntimeWorkspaceBytes > kControllerRotationRuntimeWorkspaceBytes
        ? (kOwnerRecoveryRuntimeWorkspaceBytes >
                   kTlsIdentityRuntimeWorkspaceBytes
               ? kOwnerRecoveryRuntimeWorkspaceBytes
               : kTlsIdentityRuntimeWorkspaceBytes)
        : (kControllerRotationRuntimeWorkspaceBytes >
                   kTlsIdentityRuntimeWorkspaceBytes
               ? kControllerRotationRuntimeWorkspaceBytes
               : kTlsIdentityRuntimeWorkspaceBytes);
// Owner recovery, controller rotation and TLS identity recovery are strictly
// sequenced before listeners. Their sensitive codec/runtime records therefore
// share one INTERNAL-DRAM arena instead of reserving three simultaneous BSS
// owners. The LAN actor receives this same arena only after boot handoff.
alignas(OwnerRecoveryRecord) uint8_t
    controller_rotation_workspace[kIdentityLifecycleWorkspaceBytes] = {};
static_assert(
    alignof(OwnerRecoveryRecord) >= alignof(TlsIdentityRotationRecord),
    "shared identity lifecycle arena does not satisfy TLS record alignment");
ControllerRotationRecord controller_rotation_authority = {};
ControllerRotationRuntimeResult controller_rotation_runtime_result_work = {};
bool controller_rotation_ready = false;
OwnerRecoveryRecord owner_recovery_authority = {};
uint8_t owner_recovery_spki_sha256[32] = {};
bool owner_recovery_ready = false;
TlsIdentityRotationRecord tls_identity_rotation_authority = {};
TlsIdentityDescriptor tls_identity_descriptor_work = {};
TlsIdentityRotationRecovery tls_identity_recovery_work = {};
TlsIdentityRuntimeResult tls_identity_runtime_result_work = {};
bool tls_identity_rotation_ready = false;
#endif
PersistentState protected_state;
WifiProvisioningRecovery wifi;
#elif RANGELINK_OTA_IMAGE_ROLE == 3
// The heap-backed owner and every pointer-bearing v5 permit share process
// lifetime.  No setup-local authority issuer can dangle beneath a writer.
ProductionV5OperationalOwner v5_operational_owner;
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 2
ProductionRescueMaintenanceService rescue_maintenance_service;
AtomicPersistentStore::ScratchLease rescue_pending_scratch;
HardwareSecurityStatus rescue_hardware = {};
OtaBootObservation rescue_boot_observation = {};
bool rescue_start_pending = false;
uint64_t rescue_sta_deadline_ms = 0;

struct RescuePendingStartWorkingSet final {
    V5ProtectedRootObservation protected_root;
    OtaBootObservation observation;
    OtaJournalRecord migration_preflight_journal;
    alignas(EspOtaCoordinatorPlatform) uint8_t
        observation_platform_storage[sizeof(EspOtaCoordinatorPlatform)];
    EspOtaCoordinatorPlatform *observation_platform;
    bool active;

    RescuePendingStartWorkingSet()
        : protected_root{}, observation{}, migration_preflight_journal{},
          observation_platform_storage{}, observation_platform(nullptr),
          active(false) {}

    ~RescuePendingStartWorkingSet() { clear(); }

    EspOtaCoordinatorPlatform *constructObservationPlatform() {
        if (observation_platform != nullptr) return nullptr;
        observation_platform = new (
            static_cast<void *>(observation_platform_storage))
                EspOtaCoordinatorPlatform();
        return observation_platform;
    }

    void clear() {
        if (observation_platform != nullptr) {
            observation_platform->endScratchSession();
            observation_platform->~EspOtaCoordinatorPlatform();
            observation_platform = nullptr;
        }
        CryptoProvider::secureZero(
            observation_platform_storage,
            sizeof(observation_platform_storage));
        CryptoProvider::secureZero(&protected_root,
                                   sizeof(protected_root));
        CryptoProvider::secureZero(&observation, sizeof(observation));
        CryptoProvider::secureZero(
            &migration_preflight_journal,
            sizeof(migration_preflight_journal));
        active = false;
    }
};

RescuePendingStartWorkingSet rescue_pending_start_working;
#elif RANGELINK_OTA_IMAGE_ROLE == 1
PairingClaimController pairing_claim;
#if defined(RANGELINK_INTEGRATION)
bool integration_lan_needs_preflight = false;
#endif
BoardBleApplication ble_application;
ProductionBleGattServer ble_gatt;
ProductionUwbRadio uwb_radio;
ProductionLanBridge lan_bridge;
ProductionRole1MigrationSubsystem role1_migration;
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 1 || RANGELINK_OTA_IMAGE_ROLE == 2
ProductionOtaBootGuard ota_boot_guard;
ProductionMigrationBootGuard migration_boot_guard;
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 1
ProductionEpochClock epoch_clock;
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 1 || RANGELINK_OTA_IMAGE_ROLE == 2
MonotonicMillis64 monotonic_clock;
#endif
RuntimeGate runtime_gate = RuntimeGate::Booting;
#if RANGELINK_OTA_IMAGE_ROLE == 1 || RANGELINK_OTA_IMAGE_ROLE == 2
bool state_loaded = false;
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 1
bool runtime_ready = false;
bool migration_sticky_runtime = false;
bool migration_cutover_runtime = false;
// Append-only normal-runtime handoff fact.  The BootGuard owner is destroyed
// before Wi-Fi starts, so loop() must never dereference it after this flips.
bool migration_boot_guard_normal_handoff_complete = false;
bool ota_boot_guard_normal_handoff_complete = false;
PhysicalButton physical_button;
RegistrationAccess registration_access;
uint64_t next_ble_start_attempt_ms = 0;
uint64_t next_uwb_start_attempt_ms = 0;
uint64_t next_lan_start_attempt_ms = 0;
#endif

#if RANGELINK_OTA_IMAGE_ROLE == 1 || RANGELINK_OTA_IMAGE_ROLE == 2
PersistentState &runtimeState() { return protected_state; }
AtomicPersistentStore &runtimeStore() { return protected_state_store; }

bool verifyFactoryIdentityBeforeRuntime(
    AtomicPersistentStore::ScratchLease &scratch,
    uint8_t recovery_spki_sha256[32] = nullptr
) {
    if (!scratch.valid()) return false;
    FactoryIdentityBindingV1 factory_identity = {};
    const FactoryIdentityStatus status = platformLoadAndVerifyFactoryIdentity(
        protected_store, runtimeState(), scratch.data(), scratch.capacity(),
        factory_identity);
    const bool verified = status == FactoryIdentityStatus::Verified;
    if (verified && recovery_spki_sha256 != nullptr) {
        memcpy(recovery_spki_sha256,
               factory_identity.recovery_public_key_sha256,
               sizeof(factory_identity.recovery_public_key_sha256));
    }
    CryptoProvider::secureZero(&factory_identity, sizeof(factory_identity));
    return verified;
}

void scrubDecodedRuntimeState() {
    clearPersistentState(protected_state);
    state_loaded = false;
}

// A decoded v4 root contains Wi-Fi, TLS, pairing and board private material.
// Any setup exit that does not enter an explicitly owned runtime must scrub it
// even though the codec's shared scratch was already wiped. Role 1 disarms the
// guard only after the normal runtime owns the state. Role 2 will instead copy
// its narrow maintenance secrets into its move-only session owner and leave
// this guard armed; it must never retain the full application state merely to
// display a maintenance gate.
class SetupDecodedStateFailureGuard final {
public:
    SetupDecodedStateFailureGuard() : armed_(true) {}
    ~SetupDecodedStateFailureGuard() {
        if (armed_) scrubDecodedRuntimeState();
#if RANGELINK_OTA_IMAGE_ROLE == 2
        // Role 2 borrows its preallocated pending-start owner for setup-only
        // journal/observation scratch. Every setup exit scrubs that transient
        // authority before loop() may reuse the owner for network startup.
        rescue_pending_start_working.clear();
#endif
    }
    void disarm() { armed_ = false; }

    SetupDecodedStateFailureGuard(
        const SetupDecodedStateFailureGuard &) = delete;
    SetupDecodedStateFailureGuard &operator=(
        const SetupDecodedStateFailureGuard &) = delete;

private:
    bool armed_;
};
#endif

#if RANGELINK_OTA_IMAGE_ROLE == 1
bool externalIdentitySetComplete() {
    const PersistentProvisioning &provisioning = runtimeState().provisioning;
    return provisioning.board_identity_provisioned &&
        provisioning.tls_identity_provisioned &&
        provisioning.ota_key_provisioned &&
        provisioning.wifi_security2_provisioned &&
        runtimeState().pairing.claim_code_provisioned;
}
#endif

#if RANGELINK_OTA_IMAGE_ROLE == 1 || RANGELINK_OTA_IMAGE_ROLE == 2
struct OfflineLocalHealthEvidence {
    OfflineSecurityProbeReport security;
    bool application_state_bound;
    bool wifi_driver;
#if RANGELINK_OTA_IMAGE_ROLE == 1
    bool ble_gatt;
    bool uwb_device;
#endif

    bool passed() const {
        return security.passed() && application_state_bound && wifi_driver
#if RANGELINK_OTA_IMAGE_ROLE == 1
            && ble_gatt && uwb_device
#endif
            ;
    }
};

OfflineLocalHealthEvidence probeOfflineLocalHealth() {
    OfflineLocalHealthEvidence evidence = {};
    evidence.security = platformProbeOfflineSecurity(
        protected_store.status(), runtimeState());
#if RANGELINK_OTA_IMAGE_ROLE == 2
    // The shipped role-2 image links no normal BLE/UWB/LAN owners. Its local
    // self-test therefore proves the protected state/security binding plus a
    // probe-owned Wi-Fi NULL-mode init/deinit without emitting frames.
    evidence.application_state_bound = evidence.security.passed();
    evidence.wifi_driver = platformProbeWifiDriverOffline();
#elif RANGELINK_OTA_IMAGE_ROLE == 1
    evidence.application_state_bound = ble_application.begin(
        runtimeState(), runtimeStore(), protected_store, uwb_radio);
    (void)registration_access.begin(protected_store);
    ble_application.setRegistrationAccess(registration_access);
    // Each probe is local-only and restores a no-radio/no-network state.  Do
    // not short-circuit: a release image should exercise every health seam on
    // every boot, while still reducing the result to a fail-closed Boolean.
    evidence.wifi_driver = platformProbeWifiDriverOffline();
    evidence.ble_gatt = evidence.application_state_bound &&
        ble_gatt.reserveRuntimeStorage() &&
        ble_gatt.probeOffline(runtimeState(), ble_application, 3000);
    evidence.uwb_device = uwb_radio.probeOffline();
#endif
    return evidence;
}

#if defined(RANGELINK_INTEGRATION)
void reportIntegrationSecurityFailures(
    const OfflineSecurityProbeReport &security
) {
    if (!security.protected_store_ready) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: test NVS");
    }
    if (!security.identity_fields_complete) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: identity fields");
    }
    if (!security.crypto_known_answer) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: crypto self-test");
    }
    if (!security.board_key_pair_matches) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: board key pair");
    }
    if (!security.board_fingerprint_matches) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: board fingerprint");
    }
    if (!security.ota_public_key_valid) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: OTA public key");
    }
    if (!security.tls_certificate_parsed) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: TLS certificate");
    }
    if (!security.tls_private_key_parsed) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: TLS private key");
    }
    if (!security.tls_key_pair_matches) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: TLS key pair");
    }
    if (!security.product_trust_anchor_valid) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: product trust anchor");
    }
    if (!security.tls_product_ca_path_matches) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: TLS CA path");
    }
    if (!security.tls_single_board_uri_san_matches) {
        Serial.println("[RANGELINK][INTEGRATION] health failure: board URI SAN");
    }
}
#endif
#endif

#if RANGELINK_OTA_IMAGE_ROLE == 1
bool stopAuthorizationPlaneForTrustLoss() {
    // Closing GATT clears channel-bound sessions. expire(0) then catches any
    // orphaned offer/session before the global radio barrier visits every
    // desired slot. LAN shutdown finally scrubs all cached PII and distances.
    ble_gatt.stop();
    ble_application.expire(0);
    const bool radio_stopped = stopAndZeroizeAllRangingRecords(
        uwb_radio, kPersistentRegistrationCapacity);
    lan_bridge.stop();
    return radio_stopped;
}

bool handleControllerRotationRestart() {
    if (!lan_bridge.controllerRotationRestartRequested()) return false;
    (void)stopAuthorizationPlaneForTrustLoss();
    runtime_ready = false;
    scrubDecodedRuntimeState();
    CryptoProvider::secureZero(
        &controller_rotation_authority,
        sizeof(controller_rotation_authority));
#if defined(RANGELINK_INTEGRATION)
    diagnostic::plannedRestart(1);
#endif
    esp_restart();
    return true;
}

bool handleOwnerRecoveryRestart() {
    if (!lan_bridge.ownerRecoveryRestartRequested()) return false;
    (void)stopAuthorizationPlaneForTrustLoss();
    runtime_ready = false;
    scrubDecodedRuntimeState();
    CryptoProvider::secureZero(
        &controller_rotation_authority,
        sizeof(controller_rotation_authority));
    CryptoProvider::secureZero(
        &owner_recovery_authority,
        sizeof(owner_recovery_authority));
#if defined(RANGELINK_INTEGRATION)
    diagnostic::plannedRestart(2);
#endif
    esp_restart();
    return true;
}

bool handleTlsIdentityRotationRestart() {
    if (!lan_bridge.tlsIdentityRotationRestartRequested()) return false;
    (void)stopAuthorizationPlaneForTrustLoss();
    runtime_ready = false;
    scrubDecodedRuntimeState();
    CryptoProvider::secureZero(
        &tls_identity_rotation_authority,
        sizeof(tls_identity_rotation_authority));
#if defined(RANGELINK_INTEGRATION)
    diagnostic::plannedRestart(3);
#endif
    esp_restart();
    return true;
}
#endif

void reportGate(RuntimeGate next) {
    if (runtime_gate == next) return;
    runtime_gate = next;
    // Only a numeric, non-secret gate code is emitted. Production has no
    // command parser and serial input can never provision or mutate state.
    Serial.printf("[RL2] gate=%u\n", static_cast<unsigned>(runtime_gate));
#if defined(RANGELINK_INTEGRATION)
    Serial.printf(
        "[RANGELINK][INTEGRATION] heap gate=%u internal=%u largest=%u psram=%u\n",
        static_cast<unsigned>(runtime_gate),
        static_cast<unsigned>(heap_caps_get_free_size(
            MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
        static_cast<unsigned>(heap_caps_get_largest_free_block(
            MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
        static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_SPIRAM)));
#endif
}

#if RANGELINK_OTA_IMAGE_ROLE == 1
bool releaseRuntimeScratchBacking() {
    const PersistentScratchBackingReleaseStatus status =
        runtimeStore().releaseIdleScratchBackingForRuntime();
    return status == PersistentScratchBackingReleaseStatus::Released ||
        status == PersistentScratchBackingReleaseStatus::AlreadyReleased;
}

bool prepareRuntimeMutationStorage() {
#if defined(RANGELINK_INTEGRATION)
    // After AP teardown, restore the LAN owner before reserving the persistent
    // codec. Otherwise the codec can consume the only remaining 20 KiB block
    // while STA is reconnecting, making the following LAN preflight fail.
    if (integration_lan_needs_preflight) return releaseRuntimeScratchBacking();
#endif
    if (wifi.provisioningActive() || !runtimeState().provisioning.wifi_provisioned) {
        return releaseRuntimeScratchBacking();
    }
    // Ordinary registration and Hub decisions write the same 20 KiB image.
    // Retain its INTERNAL backing throughout operation, before a second BLE
    // connection can fragment the remaining heap. Only AP setup releases it.
    const bool reserved = runtimeStore().reserveScratchBackingForRuntime();
#if defined(RANGELINK_INTEGRATION)
    if (!reserved) {
        Serial.printf("[RANGELINK][INTEGRATION] Runtime codec reserve failed free=%u largest=%u\n",
            static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
            static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
    }
#endif
    return reserved;
}

class RuntimeScratchReservationGuard final {
public:
    ~RuntimeScratchReservationGuard() {
        if (!prepareRuntimeMutationStorage()) {
            runtime_ready = false;
            reportGate(RuntimeGate::OtaRecovery);
        }
    }
};

bool authorizedRangingDemand(uint64_t epoch_ms) {
    if (epoch_ms == 0) return false;
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        if (productionRangingSessionAuthorized(
                runtimeState().registrations[index],
                ble_application.sessionAt(index), index, epoch_ms)) {
            return true;
        }
    }
    return false;
}

bool reconcileUwbRuntimeDemand(uint64_t now_ms, uint64_t epoch_ms) {
    const bool required = authorizedRangingDemand(epoch_ms);
    if (!required) {
        if (uwb_radio.running()) uwb_radio.stop();
        return uwb_radio.standbyReady();
    }
    if (!uwb_radio.running()) {
        if (now_ms < next_uwb_start_attempt_ms) return false;
        next_uwb_start_attempt_ms =
            rangelink::core::saturatingAddMilliseconds(now_ms, 5000);
        if (!uwb_radio.begin()) return false;
        next_uwb_start_attempt_ms = 0;
    }
    return uwb_radio.healthy();
}
#endif

#if RANGELINK_OTA_IMAGE_ROLE == 2
void completePendingRescueStart(uint64_t now_ms) {
    if (rescue_pending_start_working.active) {
        scrubDecodedRuntimeState();
        rescue_pending_scratch.release();
        rescue_maintenance_service.shutdown();
        wifi.shutdown();
        rescue_start_pending = false;
        rescue_sta_deadline_ms = 0;
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    rescue_pending_start_working.active = true;
    struct AttemptCleanup final {
        ~AttemptCleanup() { rescue_pending_start_working.clear(); }
    } cleanup;

    V5ProtectedRootObservation &fresh_v5_protected_root =
        rescue_pending_start_working.protected_root;
    if (!rescue_pending_scratch.valid() ||
        !migration_boot_guard.issueV5ProtectedRootObservation(
            runtimeState(), rescue_pending_scratch,
            fresh_v5_protected_root)) {
        scrubDecodedRuntimeState();
        rescue_pending_scratch.release();
        rescue_maintenance_service.shutdown();
        wifi.shutdown();
        rescue_start_pending = false;
        rescue_sta_deadline_ms = 0;
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    state_loaded = true;
    OtaBootObservation &fresh_observation =
        rescue_pending_start_working.observation;
    EspOtaCoordinatorPlatform *observation_platform =
        rescue_pending_start_working.constructObservationPlatform();
    const bool observation_started = observation_platform != nullptr &&
        ota_boot_guard.prepareFreshMaintenanceObservationPlatform(
            *observation_platform) &&
        observation_platform->beginV5Maintenance(
            runtimeState(), fresh_v5_protected_root,
            rescue_pending_scratch);
    const bool observation_ready = observation_started &&
        observation_platform->buildObservation(
            ota_boot_guard.journal(), OtaJournalQuality::Clean,
            OtaLocalHealth::Passed, fresh_observation);
    if (observation_platform != nullptr) {
        observation_platform->endScratchSession();
    }
    fresh_observation.current_boot_session_nonce =
        rescue_boot_observation.current_boot_session_nonce;
    const bool started = observation_ready &&
        migration_boot_guard.startRescueMaintenanceService(
            runtimeState(), rescue_hardware, fresh_observation,
            ota_boot_guard, wifi,
            std::move(rescue_pending_scratch),
            rescue_maintenance_service, now_ms);
    scrubDecodedRuntimeState();
    rescue_start_pending = false;
    rescue_sta_deadline_ms = 0;
    if (!started) {
        rescue_pending_scratch.release();
        rescue_maintenance_service.shutdown();
        wifi.shutdown();
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    reportGate(RuntimeGate::MaintenanceOnlyImage);
}
#endif

#if RANGELINK_OTA_IMAGE_ROLE == 1
bool openPhysicalWifiSetupWindow(uint64_t now_ms) {
    registration_access.closeWindow();
    pairing_claim.closePhysicalWindow();
    const bool authorization_stopped = stopAuthorizationPlaneForTrustLoss();
    bool storage_ready = authorization_stopped;
#if defined(RANGELINK_INTEGRATION)
    // The stopped 22,280-byte LAN owner otherwise pins the only block large
    // enough for the 20,480-byte persistent codec. Keep it absent throughout
    // AP setup, then reload its durable receipt state before reopening LAN.
    if (storage_ready) {
        storage_ready = lan_bridge.releaseIntegrationWifiSetupResources();
        if (storage_ready) integration_lan_needs_preflight = true;
        else {
            Serial.println("[RANGELINK][INTEGRATION] Wi-Fi reset LAN release refused");
            runtime_ready = false;
            reportGate(RuntimeGate::OtaRecovery);
        }
    }
#endif
    const bool scratch_released = releaseRuntimeScratchBacking();
    const bool access_point_opened = storage_ready && scratch_released &&
        wifi.openPhysicalSoftApWindow(now_ms, kPhysicalWindowMs);
#if defined(RANGELINK_INTEGRATION)
    // Integration-only observability for a physical operation that otherwise
    // exposes no secret and has no serial command surface. Production retains
    // the numeric gate-only contract.
    if (access_point_opened) {
        Serial.println("[RANGELINK][INTEGRATION] Wi-Fi setup opened; stored credentials retained");
    } else {
        Serial.println("[RANGELINK][INTEGRATION] Wi-Fi setup unavailable; stored credentials retained");
    }
#endif
    if (access_point_opened) reportGate(RuntimeGate::WifiProvisioningRequired);
    return access_point_opened;
}

void openPairingAfterPhysicalWifiSetup(uint64_t now_ms) {
    if (wifi.takePhysicalSetupCompletion() && wifi.connected()) {
        (void)pairing_claim.openInitialClaimWindow(runtimeState(), now_ms, kPhysicalWindowMs);
    }
}

void handlePhysicalButton(uint64_t now_ms) {
    registration_access.tick(now_ms);
    const auto action = physical_button.update(
        digitalRead(kPhysicalProvisioningButtonPin) == LOW, now_ms);
#if defined(RANGELINK_INTEGRATION)
    if (physical_button.completed()) {
        Serial.printf("[RANGELINK][INTEGRATION] FLASH held_ms=%llu action=%u glitches=%u\n",
            static_cast<unsigned long long>(physical_button.heldMs()),
            static_cast<unsigned>(action),
            static_cast<unsigned>(physical_button.releaseGlitches()));
    }
#endif
    if (!state_loaded) return;
    if (action == PhysicalButtonAction::ConfigureWifi) {
        (void)openPhysicalWifiSetupWindow(now_ms);
    } else if (action == PhysicalButtonAction::OpenRegistration) {
        const bool opened = runtimeState().pairing.pairing_provisioned &&
            wifi.connected() && registration_access.openWindow();
#if defined(RANGELINK_INTEGRATION)
        if (opened) {
            Serial.println("[RANGELINK][INTEGRATION] Phone registration window opened for 120 seconds");
        } else {
            Serial.println("[RANGELINK][INTEGRATION] Set the phone registration password in SmartThings first");
        }
#else
        (void)opened;
#endif
    } else if (action == PhysicalButtonAction::PairSmartThings && wifi.connected() &&
               !wifi.provisioningActive()) {
        (void)pairing_claim.openRepairingWindow(runtimeState(), now_ms, kPhysicalWindowMs);
    }
}

#if defined(RANGELINK_INTEGRATION)
class IntegrationNoMaintenanceReceiptEvidence final
    : public Role1MaintenanceReceiptRecoveryEvidence {
public:
    bool crossImageMaintenancePresent() const override { return false; }
    bool migrationOpenJournalAbsent() const override { return true; }

    bool migrationOpenCommitEvidence(
        const LanMaintenanceAdmission &,
        uint8_t image_hash[32]
    ) const override {
        CryptoProvider::secureZero(image_hash, 32);
        return false;
    }

    bool migrationCutoverDownstreamAnchor(
        bool &present,
        uint8_t image_hash[32]
    ) const override {
        present = false;
        CryptoProvider::secureZero(image_hash, 32);
        return true;
    }

    bool migrationCutoverCommitEvidence(
        const LanMaintenanceAdmission &,
        uint8_t image_hash[32]
    ) const override {
        CryptoProvider::secureZero(image_hash, 32);
        return false;
    }
};

void runIntegrationLoop(uint64_t now_ms) {
    if (!runtime_ready) return;
    RuntimeScratchReservationGuard scratch_reservation_guard;
    handlePhysicalButton(now_ms);
    if (!runtime_ready) return;
    wifi.loop(now_ms);
    openPairingAfterPhysicalWifiSetup(now_ms);
    if (wifi.provisioningActive() ||
        wifi.state() == ProductionWifiState::PersistenceError) {
        (void)stopAuthorizationPlaneForTrustLoss();
        reportGate(RuntimeGate::WifiProvisioningRequired);
        return;
    }
    if (integration_lan_needs_preflight) {
        // No application callbacks or BLE restart may run against the
        // released owner. The already-rebound radio remains the terminator.
        if (!wifi.connected()) {
            reportGate(wifi.state() == ProductionWifiState::CredentialsMissing
                ? RuntimeGate::WifiProvisioningRequired : RuntimeGate::WifiConnecting);
            return;
        }
        const IntegrationNoMaintenanceReceiptEvidence evidence;
        if (!lan_bridge.preflightMaintenanceReceiptRecovery(
                runtimeState(), runtimeStore(), protected_store,
                protected_store, evidence)) {
            Serial.println("[RANGELINK][INTEGRATION] Wi-Fi reset LAN restore failed");
            runtime_ready = false;
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        integration_lan_needs_preflight = false;
        // Recreate both long-lived owners before BLE/TLS can fragment the
        // memory just released by the temporary AP servers.
        if (!prepareRuntimeMutationStorage()) {
            runtime_ready = false;
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
    }
    if (wifi.connected()) epoch_clock.beginNetworkSynchronization();
    uint64_t clock_monotonic_ms = 0;
    const uint64_t epoch_ms = epoch_clock.nowEpochMs(&clock_monotonic_ms);
    if (epoch_ms == 0) {
        // probeOffline() deliberately leaves a validated controller/host and
        // GATT database enabled but non-advertising so the trusted-time path
        // can promote that exact owner without re-registering Bluedroid SMP
        // or the GATT application.  stop() is required only after BLE has
        // actually entered the advertising/runtime state.  Calling it on the
        // dormant handoff destroys the one-shot registration and a later
        // begin() fails under production memory pressure.
        if (ble_gatt.running()) ble_gatt.stop();
        ble_application.expire(0);
        (void)stopAndZeroizeAllRangingRecords(
            uwb_radio, kPersistentRegistrationCapacity);
        if (!wifi.connected()) {
            lan_bridge.stop();
        } else if (!lan_bridge.running() &&
                   now_ms >= next_lan_start_attempt_ms) {
            next_lan_start_attempt_ms =
                rangelink::core::saturatingAddMilliseconds(now_ms, 2000);
            (void)lan_bridge.begin(
                runtimeState(), runtimeStore(), protected_store,
                protected_store, ble_application, pairing_claim, uwb_radio);
        }
        if (lan_bridge.running()) {
            lan_bridge.loop(now_ms, 0, &epoch_clock);
        }
        reportGate(wifi.connected() ? RuntimeGate::ClockSynchronizing
                                    : RuntimeGate::WifiConnecting);
        return;
    }
    ble_application.expire(epoch_ms);
    if (!ble_gatt.running() && now_ms < next_ble_start_attempt_ms) {
        reportGate(RuntimeGate::BleStarting);
        return;
    }
    if (!ble_gatt.running()) {
        next_ble_start_attempt_ms = rangelink::core::saturatingAddMilliseconds(
            now_ms, 5000);
        if (!ble_gatt.begin(runtimeState(), ble_application)) {
            reportGate(RuntimeGate::BleStarting);
            return;
        }
        next_ble_start_attempt_ms = 0;
    }
    ble_gatt.loop(now_ms, epoch_ms);
    const bool uwb_ready = reconcileUwbRuntimeDemand(now_ms, epoch_ms);
    uwb_radio.reconcile(
        ble_application, runtimeState(), clock_monotonic_ms, epoch_ms);

    if (!wifi.connected()) {
        lan_bridge.stop();
    } else if (!lan_bridge.running() &&
               now_ms >= next_lan_start_attempt_ms) {
        next_lan_start_attempt_ms =
            rangelink::core::saturatingAddMilliseconds(now_ms, 2000);
        (void)lan_bridge.begin(
            runtimeState(), runtimeStore(), protected_store, protected_store,
            ble_application, pairing_claim, uwb_radio);
    }

    ProductionUwbEvent event = {};
    while (uwb_radio.pollEvent(event)) {
        if (event.type == ProductionUwbEventType::SessionStarted) {
            (void)ble_application.acknowledgeSessionStarted(
                event.record_index, event.start_generation, epoch_ms);
        }
        lan_bridge.observeUwbEvent(event);
        CryptoProvider::secureZero(&event, sizeof(event));
    }
    if (lan_bridge.running()) {
        lan_bridge.loop(now_ms, epoch_ms, &epoch_clock);
    }

    if (!ble_gatt.ready() || ble_gatt.faulted()) {
        reportGate(RuntimeGate::BleStarting);
    } else if (!uwb_ready) {
        reportGate(RuntimeGate::UwbStarting);
    } else if (!wifi.connected()) {
        reportGate(RuntimeGate::WifiConnecting);
    } else if (!lan_bridge.healthy()) {
        reportGate(RuntimeGate::LanStarting);
    } else {
        // Never emit production gate=12 from an unlocked integration board.
        reportGate(RuntimeGate::IntegrationReady);
    }
}
#endif

// Returns true once a requested migration restart has consumed this loop
// iteration.  esp_restart() is reached only after the subsystem has closed the
// TLS listener/session, scrubbed its transport workspace and synchronously
// quiesced every normal writer/radio.
bool handleRole1MigrationRestart() {
    if (!role1_migration.restartRequested()) return false;
    if (!role1_migration.prepareSafeRestart()) {
        reportGate(RuntimeGate::OtaRecovery);
        return true;
    }
    scrubDecodedRuntimeState();
#if defined(RANGELINK_INTEGRATION)
    diagnostic::plannedRestart(4);
#endif
    esp_restart();
    return true;
}
#endif

} // namespace

void setup() {
    Serial.begin(115200);
#if defined(RANGELINK_INTEGRATION)
    heap_caps_register_failed_alloc_callback(captureAllocationFailure);
    diagnostic::begin();
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 1 || RANGELINK_OTA_IMAGE_ROLE == 2
    // The WROVER production contract exposes PSRAM only to ESP-IDF's
    // Wi-Fi/lwIP packet allocator.  Arduino otherwise overwrites the audited
    // static-buffer sdkconfig with a 32-entry internal dynamic pool.
    WiFi.useStaticBuffers(true);
#endif
#if defined(RANGELINK_INTEGRATION)
    Serial.println(
        "[RANGELINK][INTEGRATION] TEST ONLY - NOT A PRODUCTION DEVICE");
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 1
    pinMode(kPhysicalProvisioningButtonPin, INPUT_PULLUP);
#if defined(RANGELINK_INTEGRATION)
    if (digitalRead(kPhysicalProvisioningButtonPin) == HIGH) {
        Serial.println("[RANGELINK][INTEGRATION] FLASH GPIO0 idle=1");
    } else {
        Serial.println("[RANGELINK][INTEGRATION] FLASH GPIO0 idle=0");
    }
#endif
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 3
    const ProductionV5OperationalOwnerResult v5_boot =
        v5_operational_owner.begin();
    const bool v5_roots_ready =
        v5_boot.status ==
            ProductionV5OperationalOwnerStatus::ActiveRuntimeReady &&
        v5_boot.active_runtime_allowed &&
        v5_operational_owner.activeRuntimeReady();
    (void)v5_roots_ready;
    // The real authority/capsule/OTA/live-root reconcile above is mandatory and
    // naturally links the Role-3 boot/forward-rollback implementation.  The
    // application writer/network runtime is not yet composed in this image, so
    // even a valid retained permit cannot open a partial or Role-1 fallback
    // runtime.  Gate 16 remains fail-closed until that full owner is attached.
    reportGate(RuntimeGate::OperationalRuntimeUnavailable);
    return;
#else
    const HardwareSecurityStatus security = protected_store.begin();
    if (!security.productionAuthorizationAllowed()) {
        reportGate(RuntimeGate::HardwareSecurityUnavailable);
        return;
    }
#if RANGELINK_OTA_IMAGE_ROLE == 1
    // Recover the protected rollback anchor before any listener or credential
    // transition can run. Corruption/divergence is not equivalent to an empty
    // first-boot anchor and therefore fails the production boot closed.
    if (!epoch_clock.begin(protected_store)) {
        reportGate(RuntimeGate::ProtectedStateCorrupt);
        return;
    }
#endif
    SetupDecodedStateFailureGuard decoded_state_guard;
    const StateCodecStatus loaded = runtimeStore().load(
        protected_store, runtimeState());
#if RANGELINK_OTA_IMAGE_ROLE == 2
    // A role-2 image may recover from a retired or damaged v4 root only after
    // the migration owner proves exact CUTOVER_ARMED + LegacyForbidden state
    // and decodes the authority-referenced v5 capsule below.  Until that proof
    // succeeds this cleared value grants no identity, Wi-Fi or OTA authority.
    const bool legacy_root_loaded = loaded == StateCodecStatus::Ok;
    if (!legacy_root_loaded) scrubDecodedRuntimeState();
#elif RANGELINK_OTA_IMAGE_ROLE == 1
    if (loaded == StateCodecStatus::Empty) {
        reportGate(RuntimeGate::FactoryBundleMissing);
        return;
    }
    if (loaded != StateCodecStatus::Ok) {
        reportGate(RuntimeGate::ProtectedStateCorrupt);
        return;
    }
    state_loaded = true;

#if defined(RANGELINK_INTEGRATION)
    // Reversible integration images intentionally omit immutable FIB mirrors,
    // migration/OTA release journals and eFuse-backed factory evidence. Keep
    // those production-only authorities uninitialized, bind only the ordinary
    // application state, and start the same Wi-Fi/BLE/UWB/LAN implementations.
    // Keep identity, key and certificate validation identical to production,
    // but do not initialize and tear down every radio as an offline probe.
    // The live integration loop owns Wi-Fi/BLE/UWB startup and reports their
    // existing component-specific gates, which avoids probe/runtime driver
    // lifecycle differences on an unlocked lab board.
    const OfflineSecurityProbeReport integration_security =
        platformProbeOfflineSecurity(protected_store.status(), runtimeState());
    if (!integration_security.passed()) {
        reportIntegrationSecurityFailures(integration_security);
        reportGate(RuntimeGate::OfflineHealthFailed);
        return;
    }
    if (!ble_application.begin(
            runtimeState(), runtimeStore(), protected_store, uwb_radio)) {
        Serial.println(
            "[RANGELINK][INTEGRATION] health failure: application state");
        reportGate(RuntimeGate::OfflineHealthFailed);
        return;
    }
    (void)registration_access.begin(protected_store);
    ble_application.setRegistrationAccess(registration_access);
    if (!ble_gatt.reserveRuntimeStorage() ||
        !ble_gatt.probeOffline(runtimeState(), ble_application, 3000)) {
        Serial.println(
            "[RANGELINK][INTEGRATION] health failure: BLE runtime preparation");
        reportGate(RuntimeGate::OfflineHealthFailed);
        return;
    }
    if (!uwb_radio.reserveRuntimeStorage()) {
        Serial.println(
            "[RANGELINK][INTEGRATION] health failure: UWB runtime reservation");
        reportGate(RuntimeGate::OfflineHealthFailed);
        return;
    }
    const IntegrationNoMaintenanceReceiptEvidence integration_receipt_evidence;
    if (!lan_bridge.preflightMaintenanceReceiptRecovery(
            runtimeState(), runtimeStore(), protected_store,
            protected_store, integration_receipt_evidence)) {
        Serial.println(
            "[RANGELINK][INTEGRATION] health failure: LAN receipt preflight");
        reportGate(RuntimeGate::OfflineHealthFailed);
        return;
    }
    if (!externalIdentitySetComplete()) {
        reportGate(RuntimeGate::ExternalCredentialMissing);
        return;
    }
    if (!wifi.powerPolicy().begin(protected_store, monotonic_clock.sample(millis()))) {
        Serial.println("[RANGELINK][POWERBANK] saved settings unavailable; using Wi-Fi power save");
    }
    (void)lan_bridge.attachWifiPowerPolicy(wifi.powerPolicy());
    if (!wifi.begin(
            runtimeState(), runtimeStore(), protected_store,
            protected_store, protected_store, protected_store,
            security.productionAuthorizationAllowed())) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    if (!prepareRuntimeMutationStorage()) {
        wifi.shutdown();
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    runtime_ready = true;
    decoded_state_guard.disarm();
    reportGate(runtimeState().provisioning.wifi_provisioned
        ? RuntimeGate::WifiConnecting
        : RuntimeGate::WifiProvisioningRequired);
    return;
#endif

    // Authenticate both immutable factory-identity mirrors and compare their
    // chip/key/certificate binding with fresh hardware and protected-state
    // observations before migration recovery, an offline probe, a physical
    // button action, or any RF/network owner can run.  The store's sole
    // internal scratch arena is borrowed sequentially and scrubbed on release;
    // no second credential-sized workspace is retained in static DRAM.
    AtomicPersistentStore::ScratchLease factory_identity_scratch =
        runtimeStore().acquireScratchLease();
    if (!factory_identity_scratch.valid()) {
        reportGate(RuntimeGate::FactoryIdentityRejected);
        return;
    }
    const bool factory_identity_verified =
        verifyFactoryIdentityBeforeRuntime(
            factory_identity_scratch, owner_recovery_spki_sha256);
    factory_identity_scratch.release();
    if (!factory_identity_verified) {
        reportGate(RuntimeGate::FactoryIdentityRejected);
        return;
    }

    // The encrypted migration WAL and its PreFreezeIntent 2PC recovery run
    // before the offline application bind and before any writer, radio, AP or
    // listener can start.  Failure never falls through to a normal runtime.
    if (!role1_migration.beginEarly(
            runtimeState(), runtimeStore(), protected_store,
            ota_journal_store, lan_bridge, ble_application, ble_gatt,
            uwb_radio, epoch_clock, wifi)) {
        if (handleRole1MigrationRestart()) return;
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 2
    OfflineLocalHealthEvidence offline_health = {};
#endif
    // Borrow the store's one internal image scratch for the complete offline
    // OTA/migration preflight.  Its move-only lease prevents a second borrower
    // and scrubs all 20 KiB before any radio or network path is enabled.
    AtomicPersistentStore::ScratchLease scratch =
        runtimeStore().acquireScratchLease();
    if (!scratch.valid()) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
#if RANGELINK_OTA_IMAGE_ROLE == 1
    // Route a protected post-cutover request before application bind or any
    // Wi-Fi/BLE/UWB offline probe.  Pending recovery therefore starts no
    // normal writer, listener or RF owner in this boot.
    if (!role1_migration.preflightCutoverRecovery(scratch)) {
        if (handleRole1MigrationRestart()) return;
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    // The LAN 2.1 receipt WAL is a cross-image safety authority.  Resolve a
    // retained direct-maintenance admission from the already-classified
    // transport/cutover stores before even an offline application/RF probe or
    // any physical Wi-Fi mutation can run.  Mismatch/corruption permanently
    // fences every normal writer and listener in this boot.
    // Receipt abort evidence hashes the full protected v4 image through the
    // store's sole scratch arena.  The cutover classifier above has finished
    // with this lease, so release it for the receipt fence and reacquire the
    // same bounded arena before any later boot authority is observed.
    scratch.release();
    if (!role1_migration.preflightMaintenanceReceiptRecovery()) {
        if (handleRole1MigrationRestart()) return;
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    scratch = runtimeStore().acquireScratchLease();
    if (!scratch.valid()) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    if (handleRole1MigrationRestart()) return;
    if (role1_migration.cutoverParkingMaintenanceRequired()) {
        if (!role1_migration.releaseBootWorkingSetBeforeNetwork()) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        scratch.release();
        migration_cutover_runtime = true;
        reportGate(RuntimeGate::MigrationMaintenance);
        return;
    }

    // Classify a retained phase-12 rescue-validation write before the normal
    // offline application probe.  That probe binds BLE/UWB application state,
    // so it is forbidden on a boot that may resume the private migration
    // writer.  An empty phase-12 store leaves the one-shot classifier consumed
    // and continues into the ordinary Role-1 boot decision below.
    if (!role1_migration.preflightRescueValidationWriteRecovery(scratch)) {
        if (handleRole1MigrationRestart()) return;
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    if (handleRole1MigrationRestart()) return;

    if (role1_migration.rescueValidationWritePreflightRequired()) {
        // Phase 12 needs source-security adequacy, not normal application/RF
        // health.  This probe reads only the protected security/root state; it
        // does not bind the application, initialize the Wi-Fi driver, or touch
        // BLE/UWB/LAN.  A failed report stops before the common OTA guard, so
        // neither a terminal nor a network side effect can be manufactured.
        const OfflineSecurityProbeReport phase12_source_security =
            platformProbeOfflineSecurity(
                protected_store.status(), runtimeState());
        if (!phase12_source_security.passed()) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        // The common OTA guard performs the fresh physical target observation
        // for the exact retained phase-12 journal.  Passed here means only the
        // source-security report above passed; normal application/RF health
        // was deliberately not observed.  Only the typed
        // ContinueRescueValidationWrite terminal may authorize this branch.
        const bool phase12_ota_ready = ota_boot_guard.begin(
            runtimeState(), runtimeStore(), protected_store,
            ota_journal_store, protected_store,
            protected_store, protected_store, protected_store,
            protected_store, scratch, security, false,
            OtaLocalHealth::Passed);
        if (!phase12_ota_ready ||
            !ota_boot_guard.rescueValidationWriteReady() ||
            !role1_migration.authorizeRescueValidationWriteRetry(
                ota_boot_guard) ||
            !role1_migration.stickyResumeRequired() ||
            role1_migration.stickyReason() !=
                ProductionRole1MigrationStickyReason::
                    RescueValidationWriteRetry ||
            !role1_migration.releaseBootWorkingSetBeforeNetwork()) {
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        scratch.release();
        if (!externalIdentitySetComplete()) {
            reportGate(RuntimeGate::ExternalCredentialMissing);
            return;
        }
        if (!wifi.beginStoredStaOnly(
                runtimeState(), security.productionAuthorizationAllowed())) {
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        migration_sticky_runtime = true;
        decoded_state_guard.disarm();
        reportGate(RuntimeGate::MigrationMaintenance);
        return;
    }

    // Only a boot with no active transport campaign can open this allocation
    // gap. The cutover and phase-12 branches returned above, while every
    // retained migration campaign keeps its scratch continuously owned for
    // sticky reconciliation. This intentionally includes a not-yet-classified
    // pristine authority/lifecycle bootstrap: the gap is non-mutating, and
    // scratch is reacquired before the later authority/OTA reads and bootstrap
    // seeding. Releasing the lease alone is insufficient: the typed store
    // transition below wipes and actually frees the 20,480-byte INTERNAL
    // backing before the local-only Wi-Fi/BLE/UWB probes allocate.
    const bool ordinary_offline_probe_scratch_gap =
        !role1_migration.campaignPresent();
    if (ordinary_offline_probe_scratch_gap) {
        scratch.release();
        if (scratch.valid() ||
            runtimeStore().releaseIdleScratchBackingForOfflineProbe() !=
                PersistentScratchBackingReleaseStatus::Released) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
    }
    const OfflineLocalHealthEvidence offline_health =
        probeOfflineLocalHealth();
    // Every probe has returned to its offline/no-radio state. Reacquire the
    // exact INTERNAL scratch before reconcile, either boot guard, persistent
    // mutation, authentication, listener, or network startup. Allocation
    // failure cannot fall through to a partially authorized runtime.
    if (ordinary_offline_probe_scratch_gap) {
        scratch = runtimeStore().acquireScratchLease();
        if (!scratch.valid()) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
    }
    // This is the authoritative Role-1 migration boot decision.  It consumes
    // any fresh terminal proof/capsule evidence in the same call and must run
    // before either legacy migration/OTA guard can reload those stores.
    const ProductionRole1MigrationSubsystemBootResult migration_result =
        role1_migration.reconcileBoot(
            scratch, offline_health.passed()
                ? OtaLocalHealth::Passed : OtaLocalHealth::Failed);
    (void)migration_result;
    if (handleRole1MigrationRestart()) return;
    if (!role1_migration.releaseBootWorkingSetBeforeNetwork()) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }

    if (role1_migration.stickyResumeRequired()) {
        scratch.release();
        if (!offline_health.passed()) {
            reportGate(RuntimeGate::OfflineHealthFailed);
            return;
        }
        if (!externalIdentitySetComplete()) {
            reportGate(RuntimeGate::ExternalCredentialMissing);
            return;
        }
        if (!wifi.beginStoredStaOnly(
                runtimeState(), security.productionAuthorizationAllowed())) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        migration_sticky_runtime = true;
        decoded_state_guard.disarm();
        reportGate(RuntimeGate::MigrationMaintenance);
        return;
    }
    if (!role1_migration.normalRuntimeEligible()) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }

    // Reconcile the independent owner-recovery WAL before the controller
    // journal. Authorized is the cross-store authority and may have advanced
    // the controller terminal while the v4 root is still old. No ordinary
    // controller reconciliation may observe that intentional intermediate.
    scratch.release();
    OwnerRecoveryRuntimeResult owner_recovery_result =
        reconcileOwnerRecoveryRuntime(
            protected_store, protected_store, runtimeStore(), protected_store,
            runtimeState(), owner_recovery_spki_sha256,
            controller_rotation_workspace,
            sizeof(controller_rotation_workspace));
    if (owner_recovery_result.status ==
            OwnerRecoveryRuntimeStatus::AuthorityCommittedRestartRequired ||
        owner_recovery_result.status ==
            OwnerRecoveryRuntimeStatus::FinalizedRestartRequired) {
        CryptoProvider::secureZero(
            &owner_recovery_result, sizeof(owner_recovery_result));
        CryptoProvider::secureZero(
            controller_rotation_workspace,
            sizeof(controller_rotation_workspace));
        scrubDecodedRuntimeState();
#if defined(RANGELINK_INTEGRATION)
        diagnostic::plannedRestart(5);
#endif
        esp_restart();
        return;
    }
    owner_recovery_ready =
        owner_recovery_result.status == OwnerRecoveryRuntimeStatus::Ready ||
        owner_recovery_result.status == OwnerRecoveryRuntimeStatus::Initialized ||
        owner_recovery_result.status ==
            OwnerRecoveryRuntimeStatus::InterruptedWindowClosed;
    if (!owner_recovery_ready) {
        CryptoProvider::secureZero(
            &owner_recovery_result, sizeof(owner_recovery_result));
        CryptoProvider::secureZero(
            controller_rotation_workspace,
            sizeof(controller_rotation_workspace));
        reportGate(RuntimeGate::OwnerRecoveryRejected);
        return;
    }
    owner_recovery_authority = owner_recovery_result.record;
    CryptoProvider::secureZero(
        &owner_recovery_result, sizeof(owner_recovery_result));

    // Reconcile the independent controller authority journal only after the
    // migration owner has released its boot working set. The generic
    // coordinator may CAS-commit a previously NewProven authority into v4
    // state, reset its replay/result plane, and finalize the journal. No
    // listener or radio has started. A cross-root commit forces an immediate
    // clean reboot so every later offline binding observes only the new root.
    EspPersistentControllerAuthorityStateStore controller_state_store(
        runtimeState(), runtimeStore(), protected_store);
    ControllerRotationRuntimeResult &controller_result =
        controller_rotation_runtime_result_work;
    CryptoProvider::secureZero(&controller_result, sizeof(controller_result));
    (void)reconcileControllerRotationRuntimeInto(
            protected_store, controller_state_store,
            controller_rotation_workspace,
            sizeof(controller_rotation_workspace), controller_result);
    const bool controller_runtime_ready =
        controller_result.status == ControllerRotationRuntimeStatus::Ready ||
        controller_result.status == ControllerRotationRuntimeStatus::Initialized ||
        controller_result.status == ControllerRotationRuntimeStatus::Unpaired;
    if (controller_result.status ==
            ControllerRotationRuntimeStatus::ReconciledCommitted) {
        CryptoProvider::secureZero(&controller_result,
                                   sizeof(controller_result));
        CryptoProvider::secureZero(controller_rotation_workspace,
                                   sizeof(controller_rotation_workspace));
#if defined(RANGELINK_INTEGRATION)
        diagnostic::plannedRestart(6);
#endif
        esp_restart();
        return;
    }
    if (!controller_runtime_ready) {
        CryptoProvider::secureZero(&controller_result,
                                   sizeof(controller_result));
        CryptoProvider::secureZero(controller_rotation_workspace,
                                   sizeof(controller_rotation_workspace));
        reportGate(RuntimeGate::ControllerAuthorityRejected);
        return;
    }
    controller_rotation_ready = controller_result.status !=
        ControllerRotationRuntimeStatus::Unpaired;

    // The legacy factory leaf becomes TLS generation 1 exactly once.  The
    // independent A/B journal is recovered before LAN starts, and every boot
    // re-describes the credential bytes that will actually be handed to the
    // TLS listener. A journal/credential mismatch is authority loss, never a
    // reason to pick whichever slot happens to parse.
    TlsIdentityRotationRecovery &tls_recovery = tls_identity_recovery_work;
    (void)recoverTlsIdentityRotationInto(
        protected_store, controller_rotation_workspace,
        sizeof(controller_rotation_workspace), tls_recovery);
    if (tls_recovery.status ==
            TlsIdentityRotationRecoveryStatus::Absent) {
        TlsIdentityDescriptor &initial_descriptor = tls_identity_descriptor_work;
        TlsIdentityRotationRecord &initial_record =
            tls_identity_rotation_authority;
        CryptoProvider::secureZero(
            &initial_descriptor, sizeof(initial_descriptor));
        CryptoProvider::secureZero(&initial_record, sizeof(initial_record));
        const bool described = platformDescribeTlsIdentity(
            runtimeState().provisioning.board_id.bytes,
            runtimeState().provisioning.tls_certificate_der,
            runtimeState().provisioning.tls_certificate_length,
            runtimeState().provisioning.tls_private_key_der,
            runtimeState().provisioning.tls_private_key_length,
            1, initial_descriptor);
        scratch = runtimeStore().acquireScratchLease();
        const size_t credential_offset =
            (sizeof(TlsIdentityCredential) + 7U) & ~size_t(7U);
        TlsIdentityCredential *initial_credential = scratch.valid()
            ? reinterpret_cast<TlsIdentityCredential *>(scratch.data())
            : nullptr;
        if (initial_credential != nullptr) {
            CryptoProvider::secureZero(
                initial_credential, sizeof(*initial_credential));
            initial_credential->descriptor = initial_descriptor;
            initial_credential->certificate_length =
                runtimeState().provisioning.tls_certificate_length;
            initial_credential->private_key_length =
                runtimeState().provisioning.tls_private_key_length;
            memcpy(initial_credential->certificate_der,
                   runtimeState().provisioning.tls_certificate_der,
                   initial_credential->certificate_length);
            memcpy(initial_credential->private_key_der,
                   runtimeState().provisioning.tls_private_key_der,
                   initial_credential->private_key_length);
        }
        const bool credential_initialized = described &&
            initial_credential != nullptr &&
            scratch.capacity() >= credential_offset +
                kTlsIdentityCredentialRecordBytes * 2U &&
            writeTlsIdentityCredentialWithReadback(
                protected_store, 1, *initial_credential,
                scratch.data() + credential_offset,
                scratch.capacity() - credential_offset) ==
                TlsIdentityCredentialStatus::Ok;
        scratch.release();
        const bool initialized = credential_initialized &&
            initializeTlsIdentityRotation(
                runtimeState().provisioning.board_id.bytes,
                initial_descriptor, initial_record) ==
                TlsIdentityRotationStatus::Advanced &&
            initializeTlsIdentityRotationMirrors(
                protected_store, initial_record,
                controller_rotation_workspace,
                sizeof(controller_rotation_workspace)) ==
                TlsIdentityRotationRecoveryStatus::Verified;
        CryptoProvider::secureZero(
            &initial_descriptor, sizeof(initial_descriptor));
        CryptoProvider::secureZero(&initial_record, sizeof(initial_record));
        if (initialized) {
            (void)recoverTlsIdentityRotationInto(
                protected_store, controller_rotation_workspace,
                sizeof(controller_rotation_workspace), tls_recovery);
        }
    }
    if (tls_recovery.status ==
            TlsIdentityRotationRecoveryStatus::RepairRequired) {
        const bool repaired = repairTlsIdentityRotationMirror(
            protected_store, tls_recovery,
            controller_rotation_workspace,
            sizeof(controller_rotation_workspace)) ==
            TlsIdentityRotationRecoveryStatus::Verified;
        CryptoProvider::secureZero(&tls_recovery, sizeof(tls_recovery));
        if (repaired) {
            (void)recoverTlsIdentityRotationInto(
                protected_store, controller_rotation_workspace,
                sizeof(controller_rotation_workspace), tls_recovery);
        }
    }
    CryptoProvider::secureZero(&tls_recovery, sizeof(tls_recovery));
    EspPersistentTlsIdentityStateStore tls_active_store(
        runtimeState(), runtimeStore(), protected_store);
    scratch = runtimeStore().acquireScratchLease();
    const size_t credential_offset =
        (sizeof(TlsIdentityCredential) + 7U) & ~size_t(7U);
    TlsIdentityCredential *credential_work = scratch.valid()
        ? reinterpret_cast<TlsIdentityCredential *>(scratch.data())
        : nullptr;
    TlsIdentityRuntimeResult &tls_runtime_result =
        tls_identity_runtime_result_work;
    CryptoProvider::secureZero(
        &tls_runtime_result, sizeof(tls_runtime_result));
    tls_runtime_result.status = TlsIdentityRuntimeStatus::InvalidArgument;
    if (credential_work != nullptr &&
        scratch.capacity() >=
            credential_offset + kTlsIdentityCredentialRecordBytes) {
        (void)reconcileTlsIdentityRuntimeInto(
            protected_store, protected_store, tls_active_store,
            controller_rotation_workspace,
            sizeof(controller_rotation_workspace), *credential_work,
            scratch.data() + credential_offset,
            scratch.capacity() - credential_offset, tls_runtime_result);
    }
    scratch.release();
    if (tls_runtime_result.status != TlsIdentityRuntimeStatus::Ready) {
        CryptoProvider::secureZero(
            &tls_runtime_result, sizeof(tls_runtime_result));
        CryptoProvider::secureZero(&controller_result,
                                   sizeof(controller_result));
        CryptoProvider::secureZero(controller_rotation_workspace,
                                   sizeof(controller_rotation_workspace));
        reportGate(RuntimeGate::TlsIdentityRejected);
        return;
    }
    tls_identity_rotation_authority = tls_runtime_result.record;
    tls_identity_rotation_ready = true;
    CryptoProvider::secureZero(
        &tls_runtime_result, sizeof(tls_runtime_result));
    if (controller_rotation_ready) {
        controller_rotation_authority = controller_result.record;
        if (!lan_bridge.attachControllerRotation(
                protected_store, controller_rotation_authority,
                controller_rotation_workspace,
                sizeof(controller_rotation_workspace))) {
            CryptoProvider::secureZero(&controller_result,
                                       sizeof(controller_result));
            CryptoProvider::secureZero(controller_rotation_workspace,
                                       sizeof(controller_rotation_workspace));
            reportGate(RuntimeGate::ControllerAuthorityRejected);
            return;
        }
        if (!lan_bridge.attachOwnerRecovery(
                protected_store, owner_recovery_authority,
                controller_rotation_workspace,
                sizeof(controller_rotation_workspace))) {
            CryptoProvider::secureZero(&controller_result,
                                       sizeof(controller_result));
            CryptoProvider::secureZero(controller_rotation_workspace,
                                       sizeof(controller_rotation_workspace));
            reportGate(RuntimeGate::OwnerRecoveryRejected);
            return;
        }
        if (!lan_bridge.attachTlsIdentityRotation(
                protected_store, protected_store,
                tls_identity_rotation_authority,
                controller_rotation_workspace,
                sizeof(controller_rotation_workspace))) {
            CryptoProvider::secureZero(&controller_result,
                                       sizeof(controller_result));
            CryptoProvider::secureZero(controller_rotation_workspace,
                                       sizeof(controller_rotation_workspace));
            reportGate(RuntimeGate::TlsIdentityRejected);
            return;
        }
    }
    CryptoProvider::secureZero(&controller_result,
                               sizeof(controller_result));
    CryptoProvider::secureZero(controller_rotation_workspace,
                               sizeof(controller_rotation_workspace));
    scratch = runtimeStore().acquireScratchLease();
    if (!scratch.valid()) {
        reportGate(RuntimeGate::ControllerAuthorityRejected);
        return;
    }
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 2
    OtaJournalRecord &migration_preflight_journal =
        rescue_pending_start_working.migration_preflight_journal;
#else
    OtaJournalRecord migration_preflight_journal = {};
#endif
    initializeOtaJournalNone(migration_preflight_journal);
    if (ota_journal_store.load(
            protected_store, migration_preflight_journal) !=
            OtaJournalStatus::Ok) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    const bool migration_preflight_ready = migration_boot_guard.begin(
        runtimeState(), runtimeStore(), protected_store,
        protected_store, protected_store, protected_store,
        protected_store, protected_store, ota_journal_store,
        protected_store,
        migration_preflight_journal,
        scratch);
    const bool pristine_bootstrap_only = !migration_preflight_ready &&
        migration_boot_guard.status() ==
            PlatformMigrationStatus::BootstrapRequired;
    if (!migration_preflight_ready && !pristine_bootstrap_only) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
#if RANGELINK_OTA_IMAGE_ROLE == 2
    // The migration guard has now selected and freshly validated the
    // authority-owned root. `legacy_root_loaded` is only an availability gate
    // for modes the matrix classifies LegacyV4; it cannot authorize the
    // CutoverArmed v5 path.
    state_loaded = true;
    // Rescue may select either the intact v4 root or the authority-referenced
    // v5 capsule, but neither maintenance path may perform an offline probe,
    // start stored STA, or expose the TLS recovery service until the same
    // immutable chip/key/certificate mirrors pass the fresh hardware check.
    if (!verifyFactoryIdentityBeforeRuntime(scratch)) {
        reportGate(RuntimeGate::FactoryIdentityRejected);
        return;
    }
    offline_health = probeOfflineLocalHealth();
#endif
    // Reconciliation and local-only health run before any Wi-Fi, BLE
    // advertising, UWB task, or LAN listener is started. Public time and Hub
    // reachability are deliberately not confirmation inputs.
#if RANGELINK_OTA_IMAGE_ROLE == 2
    const Phase2Role2ProtectedRoot protected_root =
        migration_boot_guard.protectedRoot();
    bool ota_boot_ready = false;
    if (protected_root ==
            Phase2Role2ProtectedRoot::V5CapsuleReadOnly) {
        // Reuse the preallocated pending-start owner while it is inactive.
        // The OTA guard consumes the opaque observation synchronously; scrub
        // it immediately so setup does not retain authority metadata and does
        // not reserve the complete observation on the loop-task stack.
        V5ProtectedRootObservation &v5_protected_root =
            rescue_pending_start_working.protected_root;
        ota_boot_ready =
            migration_boot_guard.issueV5ProtectedRootObservation(
                runtimeState(), scratch, v5_protected_root) &&
            ota_boot_guard.beginV5Maintenance(
                runtimeState(), v5_protected_root,
                ota_journal_store, protected_store, scratch, security,
                offline_health.passed()
                    ? OtaLocalHealth::Passed : OtaLocalHealth::Failed);
        rescue_pending_start_working.clear();
    } else if ((protected_root == Phase2Role2ProtectedRoot::LegacyV4 ||
                pristine_bootstrap_only) && legacy_root_loaded) {
        // Shadow/ordinary RescueVerified boots and the bounded rescue-return
        // recovery path retain the original v4 OTA observer.  A corrupt or
        // absent v4 root cannot enter this branch.  No CutoverArmed tuple is
        // classified LegacyV4 by the authority-owned mode matrix.
        ota_boot_ready = ota_boot_guard.begin(
            runtimeState(), runtimeStore(), protected_store,
            ota_journal_store, protected_store,
            protected_store, protected_store, protected_store,
            protected_store, scratch, security, pristine_bootstrap_only,
            offline_health.passed()
                ? OtaLocalHealth::Passed : OtaLocalHealth::Failed);
    }
#elif RANGELINK_OTA_IMAGE_ROLE == 1
    bool ota_boot_ready = false;
    if (migration_preflight_ready) {
        // The exact non-bootstrap LegacyAllowed/LegacyV4 decision is consumed
        // before allocating the OTA guard. The move-only receipt remains live
        // through OTA begin, so a freed migration owner can never be replaced
        // by a stale bool. No migration_boot_guard access is permitted on this
        // branch after the receipt is issued.
        ProductionMigrationLegacyBootHandoffReceipt legacy_handoff =
            migration_boot_guard.releaseLegacyBootDecisionBeforeOta();
        if (!legacy_handoff.released()) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        ota_boot_ready = ota_boot_guard.begin(
            runtimeState(), runtimeStore(), protected_store,
            ota_journal_store, protected_store,
            protected_store, protected_store, protected_store,
            protected_store, scratch, security, false,
            offline_health.passed()
                ? OtaLocalHealth::Passed : OtaLocalHealth::Failed);
        if (!ota_boot_ready || !legacy_handoff.released()) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        migration_boot_guard_normal_handoff_complete = true;
    } else {
        // Only the pristine bootstrap path reaches this branch. It must keep
        // the migration owner through OTA journal seeding and the bounded
        // second begin below; the early handoff API is intentionally unused.
        ota_boot_ready = ota_boot_guard.begin(
            runtimeState(), runtimeStore(), protected_store,
            ota_journal_store, protected_store,
            protected_store, protected_store, protected_store,
            protected_store, scratch, security, true,
            offline_health.passed()
                ? OtaLocalHealth::Passed : OtaLocalHealth::Failed);
    }
#endif
    if (!ota_boot_ready) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    if (pristine_bootstrap_only) {
        if (!migration_boot_guard.begin(
                runtimeState(), runtimeStore(), protected_store,
                protected_store, protected_store, protected_store,
                protected_store, protected_store, ota_journal_store,
                protected_store,
                ota_boot_guard.journal(), scratch)) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
    }
#if RANGELINK_OTA_IMAGE_ROLE == 2
    // A LegacyV4 root grants only enough authority to reconcile a
    // pre-cutover/return OTA.  Successful flash mutations reboot inside the
    // coordinator; any terminal result that returns here remains network
    // closed.  Only the exact irreversible v5 root may start rescue service.
    if (!phase2Role2MayStartRescueService(protected_root)) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    if (!migration_boot_guard.maintenanceReady() ||
        !migration_boot_guard.rescueServiceReady() ||
        !ota_boot_guard.maintenanceReady() ||
        !ota_boot_guard.terminalObservation(rescue_boot_observation) ||
        rescue_boot_observation.current_boot_session_nonce == 0) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
#elif RANGELINK_OTA_IMAGE_ROLE == 1
    if (pristine_bootstrap_only) {
        if (!migration_boot_guard.healthy() || !ota_boot_guard.healthy() ||
            migration_boot_guard.releaseAfterNormalRuntimeHandoff() !=
                ProductionMigrationBootGuardReleaseStatus::Released) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        migration_boot_guard_normal_handoff_complete = true;
    } else if (!migration_boot_guard_normal_handoff_complete ||
               !ota_boot_guard.healthy()) {
        // The non-bootstrap migration guard was already consumed before OTA
        // allocation. Only its append-only handoff latch may be read here.
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    if (ota_boot_guard.releaseAfterNormalRuntimeHandoff() !=
            ProductionOtaBootGuardReleaseStatus::Released) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    ota_boot_guard_normal_handoff_complete = true;
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 2
    // Capture two disjoint narrow owners while the decoded root is present:
    // Wi-Fi retains only SSID/PSK and the rescue service retains only board
    // TLS/OTA identity. The setup guard then scrubs the full v4 state while a
    // move-only, already-zero scratch lease waits for stored-STA association.
    if (!rescue_maintenance_service.prepareIdentity(
            runtimeState().provisioning) ||
        !wifi.beginStoredStaOnly(
            runtimeState(), security.productionAuthorizationAllowed())) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    rescue_hardware = security;
    rescue_pending_scratch = std::move(scratch);
    if (!rescue_pending_scratch.valid()) {
        rescue_maintenance_service.shutdown();
        wifi.shutdown();
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    rescue_start_pending = true;
    rescue_sta_deadline_ms =
        rangelink::core::saturatingAddMilliseconds(
            monotonic_clock.sample(millis()),
            kRescueStaAssociationTimeoutMs);
    reportGate(RuntimeGate::MaintenanceOnlyImage);
    return;
#elif RANGELINK_OTA_IMAGE_ROLE == 1
    scratch.release();
    if (!offline_health.passed()) {
        reportGate(RuntimeGate::OfflineHealthFailed);
        return;
    }
    if (!externalIdentitySetComplete()) {
        reportGate(RuntimeGate::ExternalCredentialMissing);
        return;
    }
    if (!wifi.powerPolicy().begin(protected_store, monotonic_clock.sample(millis()))) {
        Serial.println("[RANGELINK][POWERBANK] saved settings unavailable; using Wi-Fi power save");
    }
    (void)lan_bridge.attachWifiPowerPolicy(wifi.powerPolicy());
    if (!wifi.begin(
            runtimeState(), runtimeStore(), protected_store,
            protected_store, protected_store, protected_store,
            security.productionAuthorizationAllowed())) {
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    if (!prepareRuntimeMutationStorage()) {
        wifi.shutdown();
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    runtime_ready = true;
    decoded_state_guard.disarm();
    reportGate(runtimeState().provisioning.wifi_provisioned
        ? RuntimeGate::WifiConnecting
        : RuntimeGate::WifiProvisioningRequired);
#endif
#endif
}

void loop() {
    // Arduino's loop task otherwise remains continuously runnable and can
    // starve the lower-priority CPU1 idle task. One RTOS tick bounds the poll
    // latency while allowing the task watchdog's idle subscription to run.
    delay(1);
#if defined(RANGELINK_INTEGRATION)
    reportAllocationFailure();
    diagnostic::poll();
#endif
#if RANGELINK_OTA_IMAGE_ROLE == 3
    return;
#else
#if defined(RANGELINK_INTEGRATION)
    if (!runtime_ready) return;
#endif
    const uint64_t now_ms = monotonic_clock.sample(millis());
#if RANGELINK_OTA_IMAGE_ROLE == 2
    if (!rescue_start_pending && !rescue_maintenance_service.active()) {
        return;
    }
    wifi.loop(now_ms);
    if (!wifi.storedStaOnly() || wifi.provisioningActive()) {
        rescue_maintenance_service.shutdown();
        rescue_pending_scratch.release();
        rescue_start_pending = false;
        rescue_sta_deadline_ms = 0;
        wifi.shutdown();
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    if (rescue_maintenance_service.active()) {
        if (!wifi.connected()) {
            rescue_maintenance_service.shutdown();
            wifi.shutdown();
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        const RescueTransportStatus status =
            rescue_maintenance_service.poll(now_ms);
        if (status != RescueTransportStatus::Ok &&
            status != RescueTransportStatus::NeedMore &&
            status != RescueTransportStatus::WouldBlock &&
            status != RescueTransportStatus::Completed) {
            rescue_maintenance_service.shutdown();
            wifi.shutdown();
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        reportGate(RuntimeGate::MaintenanceOnlyImage);
        return;
    }
    if (!wifi.connected()) {
        if (rescue_sta_deadline_ms != 0 &&
            now_ms >= rescue_sta_deadline_ms) {
            rescue_pending_scratch.release();
            rescue_start_pending = false;
            rescue_sta_deadline_ms = 0;
            rescue_maintenance_service.shutdown();
            wifi.shutdown();
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        reportGate(RuntimeGate::MaintenanceOnlyImage);
        return;
    }
    completePendingRescueStart(now_ms);
    return;
#elif RANGELINK_OTA_IMAGE_ROLE == 1
#if defined(RANGELINK_INTEGRATION)
    runIntegrationLoop(now_ms);
    return;
#endif
    if (migration_cutover_runtime) {
        if (handleRole1MigrationRestart()) return;
        if (!role1_migration.cutoverParkingMaintenanceRequired() ||
            !role1_migration.cutoverParkingAdvanceRequired() ||
            !role1_migration.prepareCutoverParkingAdvance()) {
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        AtomicPersistentStore::ScratchLease cutover_scratch =
            runtimeStore().acquireScratchLease();
        if (!cutover_scratch.valid()) {
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        const bool advanced = role1_migration.advanceCutoverParking(
            cutover_scratch);
        cutover_scratch.release();
        // advanceOne independently read the canonical v4 image and may have
        // decoded it transiently for evidence.  No PII-bearing root remains
        // live between irreversible durable boundaries.
        scrubDecodedRuntimeState();
        if (handleRole1MigrationRestart()) return;
        reportGate(advanced ? RuntimeGate::MigrationMaintenance
                            : RuntimeGate::OtaRecovery);
        return;
    }

    if (migration_sticky_runtime) {
        if (handleRole1MigrationRestart()) return;
        wifi.loop(now_ms);
        if (!wifi.storedStaOnly() || wifi.provisioningActive()) {
            lan_bridge.stop();
            wifi.shutdown();
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        if (!wifi.connected()) {
            lan_bridge.stop();
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::MigrationMaintenance);
            return;
        }
        epoch_clock.beginNetworkSynchronization();
        const uint64_t sticky_epoch_ms = epoch_clock.nowEpochMs();
        if (sticky_epoch_ms == 0) {
            lan_bridge.stop();
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::MigrationMaintenance);
            return;
        }
        if (!lan_bridge.running() && !role1_migration.beginStickyLan()) {
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::MigrationMaintenance);
            return;
        }
        if (lan_bridge.running()) {
            lan_bridge.loop(now_ms, sticky_epoch_ms, &epoch_clock);
        }
        if (handleRole1MigrationRestart()) return;
        reportGate(RuntimeGate::MigrationMaintenance);
        return;
    }

    if (!runtime_ready) return;
    if (handleRole1MigrationRestart()) return;
    if (handleOwnerRecoveryRestart()) return;
    if (handleTlsIdentityRotationRestart()) return;
    if (handleControllerRotationRestart()) return;
    if (role1_migration.normalWritersPermanentlyLatched()) {
        // Once migration.open reserves the v4 boundary, this boot can run only
        // the already-authenticated migration TLS flow.  Button/AP, BLE, UWB,
        // normal LAN writers and cached PII never restart.
        if (role1_migration.cutoverParkingAdvanceRequired()) {
            if (!role1_migration.prepareCutoverParkingAdvance()) {
                if (handleRole1MigrationRestart()) return;
                reportGate(RuntimeGate::OtaRecovery);
                return;
            }
            migration_cutover_runtime = true;
            runtime_ready = false;
            scrubDecodedRuntimeState();
            reportGate(RuntimeGate::MigrationMaintenance);
            return;
        }
        wifi.loop(now_ms);
        if (wifi.provisioningActive()) {
            lan_bridge.stop();
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        if (!wifi.connected()) {
            lan_bridge.stop();
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::MigrationMaintenance);
            return;
        }
        epoch_clock.beginNetworkSynchronization();
        const uint64_t migration_epoch_ms = epoch_clock.nowEpochMs();
        if (migration_epoch_ms == 0) {
            lan_bridge.stop();
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::MigrationMaintenance);
            return;
        }
        if (lan_bridge.running()) {
            lan_bridge.loop(now_ms, migration_epoch_ms, &epoch_clock);
        }
        if (handleRole1MigrationRestart()) return;
        if (role1_migration.cutoverParkingAdvanceRequired()) {
            if (!role1_migration.prepareCutoverParkingAdvance()) {
                if (handleRole1MigrationRestart()) return;
                reportGate(RuntimeGate::OtaRecovery);
                return;
            }
            migration_cutover_runtime = true;
            runtime_ready = false;
            scrubDecodedRuntimeState();
            reportGate(RuntimeGate::MigrationMaintenance);
            return;
        }
        reportGate(RuntimeGate::MigrationMaintenance);
        return;
    }

    handlePhysicalButton(now_ms);
    if (handleOwnerRecoveryRestart()) return;
    if (handleTlsIdentityRotationRestart()) return;
    if (lan_bridge.ownerRecoveryWindowActive()) {
        wifi.loop(now_ms);
        if (!wifi.connected()) {
            reportGate(RuntimeGate::OwnerRecoveryWindow);
            return;
        }
        epoch_clock.beginNetworkSynchronization();
        const uint64_t recovery_epoch_ms = epoch_clock.nowEpochMs();
        if (recovery_epoch_ms != 0 && lan_bridge.running()) {
            lan_bridge.loop(now_ms, recovery_epoch_ms, &epoch_clock);
        }
        if (handleOwnerRecoveryRestart()) return;
        if (handleTlsIdentityRotationRestart()) return;
        reportGate(RuntimeGate::OwnerRecoveryWindow);
        return;
    }
    if (!migration_boot_guard_normal_handoff_complete ||
        !ota_boot_guard_normal_handoff_complete) {
        (void)stopAuthorizationPlaneForTrustLoss();
        reportGate(RuntimeGate::OtaRecovery);
        return;
    }
    wifi.loop(now_ms);
    openPairingAfterPhysicalWifiSetup(now_ms);
    if (wifi.provisioningActive() ||
        wifi.state() == ProductionWifiState::PersistenceError) {
        (void)stopAuthorizationPlaneForTrustLoss();
        reportGate(RuntimeGate::WifiProvisioningRequired);
        return;
    }
    if (wifi.connected()) epoch_clock.beginNetworkSynchronization();
    uint64_t clock_monotonic_ms = 0;
    const uint64_t epoch_ms = epoch_clock.nowEpochMs(&clock_monotonic_ms);
    if (epoch_ms == 0) {
        // Keep only the verified-TLS initial registration listener alive.
        // Initial ownership can bootstrap only through the physical monotonic
        // window and unused factory claim. It cannot set the operational clock;
        // a fresh current-controller Hello must persist the protected time
        // anchor. BLE and every UWB grant remain synchronously closed.
        // Preserve the non-advertising offline-probe handoff until trusted
        // time is available.  A live BLE runtime is still synchronously
        // closed when time trust is lost.
        if (ble_gatt.running()) ble_gatt.stop();
        ble_application.expire(0);
        (void)stopAndZeroizeAllRangingRecords(
            uwb_radio, kPersistentRegistrationCapacity);
        if (!wifi.connected()) {
            lan_bridge.stop();
        } else if (!lan_bridge.running() &&
                   now_ms >= next_lan_start_attempt_ms) {
            next_lan_start_attempt_ms =
                rangelink::core::saturatingAddMilliseconds(now_ms, 2000);
            (void)lan_bridge.begin(
                runtimeState(), runtimeStore(), protected_store,
                protected_store, ble_application, pairing_claim, uwb_radio);
        }
        if (lan_bridge.running()) {
            lan_bridge.loop(now_ms, 0, &epoch_clock);
        }
        reportGate(wifi.connected() ? RuntimeGate::ClockSynchronizing
                                    : RuntimeGate::WifiConnecting);
        return;
    }
    RuntimeScratchReservationGuard scratch_reservation_guard;
    ble_application.expire(epoch_ms);
    if (!ble_gatt.running() && now_ms < next_ble_start_attempt_ms) {
        reportGate(RuntimeGate::BleStarting);
        return;
    }
    if (!ble_gatt.running()) {
        next_ble_start_attempt_ms = rangelink::core::saturatingAddMilliseconds(
            now_ms, 5000);
        if (!ble_gatt.begin(runtimeState(), ble_application)) {
            reportGate(RuntimeGate::BleStarting);
            return;
        }
        next_ble_start_attempt_ms = 0;
    }
    ble_gatt.loop(now_ms, epoch_ms);

    // The DW3000 owner is retained in zero-session standby, but its task and
    // stack exist only while a current approved BLE session actually grants
    // ranging. This preserves fail-closed radio semantics and internal-DRAM
    // headroom without moving STS keys into PSRAM.
    const bool uwb_ready = reconcileUwbRuntimeDemand(now_ms, epoch_ms);

    uwb_radio.reconcile(
        ble_application, runtimeState(), clock_monotonic_ms, epoch_ms);

    if (!wifi.connected()) {
        lan_bridge.stop();
    } else if (!lan_bridge.running() && now_ms >= next_lan_start_attempt_ms) {
        next_lan_start_attempt_ms = rangelink::core::saturatingAddMilliseconds(
            now_ms, 2000);
        (void)lan_bridge.begin(
            runtimeState(), runtimeStore(), protected_store,
            protected_store,
            ble_application, pairing_claim, uwb_radio);
    }

    ProductionUwbEvent event = {};
    while (uwb_radio.pollEvent(event)) {
        if (event.type == ProductionUwbEventType::SessionStarted) {
            (void)ble_application.acknowledgeSessionStarted(
                event.record_index, event.start_generation, epoch_ms);
        }
        lan_bridge.observeUwbEvent(event);
        CryptoProvider::secureZero(&event, sizeof(event));
    }
    if (lan_bridge.running()) {
        lan_bridge.loop(now_ms, epoch_ms, &epoch_clock);
    }
    if (handleControllerRotationRestart()) return;
    if (handleTlsIdentityRotationRestart()) return;
    if (handleRole1MigrationRestart()) return;
    if (role1_migration.cutoverParkingAdvanceRequired()) {
        if (!role1_migration.prepareCutoverParkingAdvance()) {
            if (handleRole1MigrationRestart()) return;
            reportGate(RuntimeGate::OtaRecovery);
            return;
        }
        migration_cutover_runtime = true;
        runtime_ready = false;
        scrubDecodedRuntimeState();
        reportGate(RuntimeGate::MigrationMaintenance);
        return;
    }
    if (role1_migration.normalWritersPermanentlyLatched()) {
        reportGate(RuntimeGate::MigrationMaintenance);
        return;
    }

    if (!ble_gatt.ready() || ble_gatt.faulted()) {
        reportGate(RuntimeGate::BleStarting);
    } else if (!uwb_ready) {
        reportGate(RuntimeGate::UwbStarting);
    } else if (!wifi.connected()) {
        reportGate(RuntimeGate::WifiConnecting);
    } else if (!lan_bridge.healthy()) {
        reportGate(RuntimeGate::LanStarting);
    } else {
        reportGate(RuntimeGate::NetworkReady);
    }
#endif
#endif
}
