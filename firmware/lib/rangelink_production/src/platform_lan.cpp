#include "rangelink_production/platform_lan.h"
#include "rangelink_production/registration_configuration.h"
#include "rangelink_production/platform_clock.h"
#include "rangelink_production/platform_security.h"
#include "rangelink_production/ble_channel_renewal.h"
#include "rangelink_production/pairing_advertisement.h"
#if defined(RANGELINK_INTEGRATION)
#include "rangelink_production/failure_journal.h"
#include "rangelink_production/lan_tx_diagnostics.h"
#endif

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include <ESPmDNS.h>
#include <mdns.h>
#include <esp_heap_caps.h>
#include <esp_tls.h>
#include <esp_tls_errors.h>
#include <esp_timer.h>
#include <fcntl.h>
#include <lwip/inet.h>
#include <lwip/sockets.h>
#include <lwip/tcp.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <new>
#include <memory>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/admission_control.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/lan_control.h"
#include "rangelink_production/lan_serialization.h"
#include "rangelink_production/role1_cutover_parking_result_write.h"
#include "rangelink_production/transient_telemetry.h"
#include "rangelink_production/tls_header_read_buffer.h"

namespace rangelink {
namespace production {
namespace {

#if defined(RANGELINK_INTEGRATION)
LanTxDiagnostics tx_diagnostics;
uint64_t diagnostic_report_ms = 0;
uint64_t diagnosticNowMs() { return static_cast<uint64_t>(esp_timer_get_time()) / 1000U; }
#endif

constexpr size_t kNormalTxBufferBytes =
    rangelink::protocol::kLanProductionOutboundMinimumFrameBytes;
constexpr size_t kTlsReadChunkBytes = 2048;
#if defined(RANGELINK_INTEGRATION)
constexpr char kLanMdnsService[] = "_rangelink-test";
#else
constexpr char kLanMdnsService[] = "_uwb-access";
#endif
// Reuse an exact 20 KiB raw allocation across physical reset and LAN restore.
// An interior aligned view keeps typed construction valid without aligned-heap
// overhead requiring a block larger than the observed post-AP 20 KiB ceiling.
constexpr size_t kLanOwnerStorageBytes = kPersistentImageMaximumBytes;
struct BorrowedTlsSocket {
    mbedtls_net_context socket = {-1};
    TlsHeaderReadBuffer header;

    static int send(void *context, const unsigned char *data, size_t length) {
        auto &self = *static_cast<BorrowedTlsSocket *>(context);
        return mbedtls_net_send(&self.socket, data, length);
    }
    static int receive(void *context, unsigned char *data, size_t length) {
        auto &self = *static_cast<BorrowedTlsSocket *>(context);
        return self.header.receive([&](uint8_t *output, size_t capacity) {
            return mbedtls_net_recv(&self.socket, output, capacity);
        }, data, length, MBEDTLS_ERR_SSL_WANT_READ, MBEDTLS_ERR_NET_RECV_FAILED);
    }
};
struct CachedLanSessionIdentity final {
    bool valid;
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> pairing_credential_id;
    core::FixedBytes<16> session_nonce;
    LanSessionIdentityStrings encoded;
};

struct CachedLanRecordIdentity final {
    bool valid;
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> registration_id;
    core::DeviceId device_id;
    uint64_t status_generation;
    uint32_t credential_generation;
    uint32_t policy_revision;
    LanRecordIdentityStrings encoded;
};

struct LanRangingIdentityCache final {
    CachedLanSessionIdentity session;
    CachedLanRecordIdentity records[kPersistentRegistrationCapacity];
};

struct LanAuxiliaryStorage final {
    ControllerRotationRecord controller_rotation_next_work;
    LanRangingIdentityCache ranging_identity_cache;
};

constexpr uint64_t kHandshakeTimeoutMs = 10000;
constexpr uint64_t kApplicationHelloTimeoutMs = 10000;
constexpr uint64_t kHeartbeatIntervalMs = 2000;
constexpr uint64_t kMessageLifetimeMs = 30000;
constexpr uint64_t kTransmitSequenceReservation = 1024;
constexpr size_t kCooledPeerDrainLimit = kLanPeerCooldownCapacity;

enum class ClientPhase : uint8_t {
    None = 0,
    Handshaking,
    AwaitingAuthentication,
    AwaitingMandatorySnapshot,
    Authenticated,
    MaintenanceAuthenticated,
    Migration,
};

enum class TxKind : uint8_t {
    None = 0,
    RegistrationConfiguration,
    WifiPowerConfiguration,
    PairingClaimResult,
    HelloResult,
    MandatorySnapshot,
    Snapshot,
    RegistrationResult,
    ThresholdResult,
    RangingSample,
    Heartbeat,
    Error,
    ControllerRotationResult,
    ControllerRotationCommitResult,
    OwnerRecoveryChallengeResult,
    OwnerRecoveryAuthorizeResult,
    TlsIdentityRotationResult,
    TlsIdentityRotationRestartResult,
    MigrationCutoverResult,
    TelemetryBatchConfiguration,
    ReceiptAcknowledgement,
};

constexpr size_t alignTlsOperation(size_t value, size_t alignment) {
    return (value + alignment - 1U) & ~(alignment - 1U);
}
constexpr size_t kTlsRotationRequestOffset = 0;
constexpr size_t kTlsRotationCredentialOffset = alignTlsOperation(
    sizeof(LanTlsIdentityRotationRequest), alignof(TlsIdentityCredential));
constexpr size_t kTlsRotationCodecOffset = alignTlsOperation(
    kTlsRotationCredentialOffset + sizeof(TlsIdentityCredential), 8U);
constexpr size_t kTlsRotationOperationWorkspaceBytes =
    kTlsRotationCodecOffset + kTlsIdentityCredentialRecordBytes * 2U;

bool isWantIo(ssize_t result) {
    // esp-tls returns TLS error codes. Socket errno may still be EAGAIN from
    // an earlier poll and must not turn allocation/authentication failures
    // into a retry on the same failed TLS context.
    return result == ESP_TLS_ERR_SSL_WANT_READ ||
        result == ESP_TLS_ERR_SSL_WANT_WRITE;
}

bool readPaddedCounter(const uint8_t *text, uint64_t &value) {
    value = 0;
    for (size_t i = 0; i < 20; ++i) {
        if (text[i] < '0' || text[i] > '9' ||
            value > (UINT64_MAX - (text[i] - '0')) / 10) return false;
        value = value * 10 + (text[i] - '0');
    }
    return value != 0;
}


bool randomUuid(core::RequestId &output) {
    core::clearFixedBytes(output);
    if (CryptoProvider::randomBytes(output.bytes, sizeof(output.bytes)) !=
        CryptoStatus::Ok) return false;
    output.bytes[6] = static_cast<uint8_t>((output.bytes[6] & 0x0FU) | 0x40U);
    output.bytes[8] = static_cast<uint8_t>((output.bytes[8] & 0x3FU) | 0x80U);
    return !core::fixedBytesAreZero(output);
}

bool bytesNonzero(const uint8_t *value, size_t length) {
    if (value == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate |= value[index];
    }
    return aggregate != 0;
}

bool migrationBindingEqual(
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

const char *statusCode(LanStatus status) {
    switch (status) {
        case LanStatus::InvalidArgument: return "invalidArgument";
        case LanStatus::ResourceLimit: return "resourceLimit";
        case LanStatus::MalformedJson: return "malformedJson";
        case LanStatus::InvalidUtf8: return "invalidUtf8";
        case LanStatus::DuplicateField: return "duplicateField";
        case LanStatus::MissingField: return "missingField";
        case LanStatus::InvalidField: return "invalidField";
        case LanStatus::UnsupportedVersion: return "unsupportedVersion";
        case LanStatus::UnsupportedMessage: return "unsupportedMessage";
        case LanStatus::InvalidBase64Url: return "invalidBase64Url";
        case LanStatus::InvalidUuid: return "invalidUuid";
        case LanStatus::IntegerOverflow: return "integerOverflow";
        case LanStatus::Expired: return "expired";
        case LanStatus::ClockSkew: return "clockSkew";
        case LanStatus::ForbiddenSecretField: return "forbiddenSecretField";
        case LanStatus::AuthenticationFailure: return "authenticationFailure";
        case LanStatus::Replay: return "replay";
        case LanStatus::OutOfOrder: return "outOfOrder";
        case LanStatus::IdempotencyConflict: return "idempotencyConflict";
        case LanStatus::PhysicalWindowClosed: return "physicalWindowClosed";
        case LanStatus::RateLimited: return "rateLimited";
        case LanStatus::AlreadyConsumed: return "alreadyConsumed";
        case LanStatus::PersistenceFailure: return "persistenceFailure";
        case LanStatus::RandomFailure: return "randomFailure";
        case LanStatus::NotFound: return "notFound";
        case LanStatus::InvalidState: return "invalidState";
        case LanStatus::Forbidden: return "forbidden";
        case LanStatus::CryptoFailure: return "cryptoFailure";
        case LanStatus::Ok: return "ok";
    }
    return "invalidState";
}

bool statusRetryable(LanStatus status) {
    return status == LanStatus::ResourceLimit ||
        status == LanStatus::PersistenceFailure ||
        status == LanStatus::RandomFailure ||
        status == LanStatus::RateLimited;
}

} // namespace

struct ProductionLanBridge::Impl final : public RangingAuthorizationTerminator {
    PersistentState *state;
    void *allocation_base;
    AtomicPersistentStore *atomic_store;
    StateBlobStore *blob_store;
    LanReceiptJournalBlobStore *receipt_store;
    AtomicLanReceiptJournal receipt_journal;
    BoardBleApplication *application;
    PairingClaimController *pairing_claim;
    RangingAuthorizationTerminator *radio_terminator;
    ControllerRotationBlobStore *controller_rotation_store;
    ControllerRotationRecord *controller_rotation_record;
    uint8_t *controller_rotation_workspace;
    size_t controller_rotation_workspace_capacity;
    bool controller_rotation_restart_requested;
    OwnerRecoveryBlobStore *owner_recovery_store;
    OwnerRecoveryRecord *owner_recovery_record;
    bool owner_recovery_window_active;
    uint64_t owner_recovery_window_deadline_ms;
    bool owner_recovery_restart_requested;
    OwnerRecoveryRecord owner_recovery_next_work;
    TlsIdentityRotationBlobStore *tls_identity_rotation_store;
    TlsIdentityCredentialBlobStore *tls_identity_credential_store;
    TlsIdentityRotationRecord *tls_identity_rotation_record;
    uint8_t *tls_identity_operation_workspace;
    size_t tls_identity_operation_workspace_capacity;
    bool tls_identity_rotation_restart_requested;

    int listener_fd;
    int client_fd;
    esp_tls_t *tls;
    BorrowedTlsSocket tls_socket;
    ClientPhase client_phase;
    uint64_t phase_started_ms;
    Ipv4PeerCooldownTable peer_cooldowns;
    uint32_t active_peer_ipv4;
    bool active_peer_known;
    bool active_peer_authenticated;
    bool server_running;
    bool mdns_running;
    PairingAdvertisementRefresh pairing_advertisement;
    bool registration_configured_for_session = false;
    WifiPowerPolicy *wifi_power_policy = nullptr;
    bool runtime_faulted;

    ProductionLanInboundFrame inbound_frame;

    Role1MigrationTransportWireWorkspace tx_workspace;
    uint8_t *tx_buffer;
    size_t tx_capacity;
    size_t tx_length;
    size_t tx_offset;
    TxKind tx_kind;
    core::RequestId tx_message_id;
    uint64_t tx_snapshot_revision;

    core::FixedBytes<16> active_session_nonce;
    core::FixedBytes<16> maintenance_session_nonce;
    LanMaintenanceAdmission maintenance_admission_work;
    uint8_t active_protocol_minor;
    bool close_after_hello_result;
    bool mark_baseline_after_snapshot;
    LanReceiptIntent
        reconciliation_intents[kProductionLanMaximumReconcileIntents];
    LanSnapshotReceipts pending_snapshot_receipts;
    bool pending_snapshot_receipts_valid;
    bool mandatory_snapshot_pending;
    core::RequestId mandatory_snapshot_correlation;
    bool force_snapshot;
    bool force_snapshot_has_correlation;
    core::RequestId force_snapshot_correlation;
    uint64_t last_sent_board_revision;
    uint64_t last_heartbeat_ms;

    uint64_t tx_next_sequence;
    uint64_t tx_reserved_end;

    LanAuxiliaryStorage &auxiliary;
    ProductionUwbEvent latest_samples[kPersistentRegistrationCapacity];
    bool sample_pending[kPersistentRegistrationCapacity];
    uint64_t sample_sequence[kPersistentRegistrationCapacity];
    uint64_t last_sample_stream_sent_ms;
    uint64_t pending_batch_sequence = 0;
    uint8_t next_sample_index;
    uint8_t legacy_sample_mask = 0;
    bool ranging_batch_enabled = false;
    bool batch_ack_enabled = false;
    bool result_confirmation_enabled = false;
    bool deleted_retirement_requested = false;
    bool deleted_retirement_enabled = false;
    bool retirement_reconcile_clear = false;

    uint64_t now_monotonic_ms;
    uint64_t now_epoch_ms;
    ProductionEpochClock *trusted_clock;
    uint8_t tls_leaf_sha256[32];

    ProductionRole1MigrationLanTransport *migration_transport;
    Role1CutoverParkingAuthenticatedIngress *cutover_ingress;
    EspRole1MigrationTlsIo migration_tls_io;
    bool sticky_migration_boot;
    bool migration_v4_boundary_latched;
    bool migration_normal_lan_frozen;
    Role1MigrationAuthenticatedSessionBinding migration_binding;
    core::RequestId migration_operation_id;
    bool suppress_migration_disconnect;
    bool cutover_boundary_latched;
    bool cutover_result_fully_written;
    core::RequestId cutover_campaign_operation_id;
    Role1CutoverParkingResultWriteTracker cutover_result_write;
    const Role1MaintenanceReceiptRecoveryEvidence *
        boot_receipt_recovery_evidence;
    bool receipt_preflight_complete;
    bool receipt_preflight_failed;

    explicit Impl(LanAuxiliaryStorage &queue)
        : state(nullptr), allocation_base(nullptr), atomic_store(nullptr), blob_store(nullptr),
          receipt_store(nullptr), receipt_journal(),
          application(nullptr), pairing_claim(nullptr),
          radio_terminator(nullptr), controller_rotation_store(nullptr),
          controller_rotation_record(nullptr),
          controller_rotation_workspace(nullptr),
          controller_rotation_workspace_capacity(0),
          controller_rotation_restart_requested(false),
          owner_recovery_store(nullptr),
          owner_recovery_record(nullptr),
          owner_recovery_window_active(false),
          owner_recovery_window_deadline_ms(0),
          owner_recovery_restart_requested(false),
          owner_recovery_next_work{}, tls_identity_rotation_store(nullptr),
          tls_identity_credential_store(nullptr),
          tls_identity_rotation_record(nullptr),
          tls_identity_operation_workspace(nullptr),
          tls_identity_operation_workspace_capacity(0),
          tls_identity_rotation_restart_requested(false), listener_fd(-1),
          client_fd(-1), tls(nullptr), client_phase(ClientPhase::None),
          phase_started_ms(0), active_peer_ipv4(0),
          active_peer_known(false), active_peer_authenticated(false),
          server_running(false), mdns_running(false),
          runtime_faulted(false), inbound_frame(), tx_workspace{},
          tx_buffer(nullptr),
          tx_capacity(0), tx_length(0), tx_offset(0),
          tx_kind(TxKind::None), tx_snapshot_revision(0),
          active_session_nonce{}, maintenance_session_nonce{},
          maintenance_admission_work{},
          active_protocol_minor(0), close_after_hello_result(false),
          mark_baseline_after_snapshot(false), reconciliation_intents{},
          pending_snapshot_receipts{},
          pending_snapshot_receipts_valid(false),
          mandatory_snapshot_pending(false), force_snapshot(false),
          force_snapshot_has_correlation(false), last_sent_board_revision(0),
          last_heartbeat_ms(0), tx_next_sequence(0), tx_reserved_end(0),
          auxiliary(queue),
          last_sample_stream_sent_ms(0), next_sample_index(0),
          now_monotonic_ms(0), now_epoch_ms(0),
          trusted_clock(nullptr),
          tls_leaf_sha256{},
          migration_transport(nullptr), cutover_ingress(nullptr),
          migration_tls_io(),
          sticky_migration_boot(false),
          migration_v4_boundary_latched(false),
          migration_normal_lan_frozen(false), migration_binding{},
          migration_operation_id{}, suppress_migration_disconnect(false),
          cutover_boundary_latched(false),
          cutover_result_fully_written(false),
          cutover_campaign_operation_id{}, cutover_result_write{} {
        boot_receipt_recovery_evidence = nullptr;
        receipt_preflight_complete = false;
        receipt_preflight_failed = false;
        memset(&tx_message_id, 0, sizeof(tx_message_id));
        memset(&active_session_nonce, 0, sizeof(active_session_nonce));
        memset(&mandatory_snapshot_correlation, 0,
               sizeof(mandatory_snapshot_correlation));
        memset(&force_snapshot_correlation, 0,
               sizeof(force_snapshot_correlation));
        memset(&cutover_campaign_operation_id, 0,
               sizeof(cutover_campaign_operation_id));
        memset(latest_samples, 0, sizeof(latest_samples));
        memset(sample_pending, 0, sizeof(sample_pending));
        memset(sample_sequence, 0, sizeof(sample_sequence));
        CryptoProvider::secureZero(
            &auxiliary.ranging_identity_cache,
            sizeof(auxiliary.ranging_identity_cache));
    }

    ~Impl() {
        stopServer();
        tx_buffer = nullptr;
        tx_capacity = 0;
        auxiliary.~LanAuxiliaryStorage();
        CryptoProvider::secureZero(&auxiliary, sizeof(auxiliary));
        heap_caps_free(&auxiliary);
        CryptoProvider::secureZero(latest_samples, sizeof(latest_samples));
        CryptoProvider::secureZero(sample_sequence, sizeof(sample_sequence));
        CryptoProvider::secureZero(reconciliation_intents,
                                   sizeof(reconciliation_intents));
        CryptoProvider::secureZero(
            &maintenance_admission_work,
            sizeof(maintenance_admission_work));
        CryptoProvider::secureZero(
            &owner_recovery_next_work,
            sizeof(owner_recovery_next_work));
        if (tls_identity_operation_workspace != nullptr) {
            CryptoProvider::secureZero(
                tls_identity_operation_workspace,
                tls_identity_operation_workspace_capacity);
            heap_caps_free(tls_identity_operation_workspace);
            tls_identity_operation_workspace = nullptr;
            tls_identity_operation_workspace_capacity = 0;
        }
    }

    void clearRx() {
        inbound_frame.clear();
    }

    bool attachMigration(
        ProductionRole1MigrationLanTransport &transport
    ) {
        if (server_running || client_fd >= 0 || tls != nullptr ||
            tx_length != 0 || tx_buffer == nullptr ||
            tx_capacity < kNormalTxBufferBytes ||
            migration_transport != nullptr) {
            return false;
        }
        migration_transport = &transport;
        CryptoProvider::secureZero(tx_buffer, tx_capacity);
        return true;
    }

    bool attachCutoverIngress(
        Role1CutoverParkingAuthenticatedIngress &ingress
    ) {
        if (server_running || client_fd >= 0 || tls != nullptr ||
            tx_length != 0 || cutover_ingress != nullptr ||
            cutover_boundary_latched) {
            return false;
        }
        cutover_ingress = &ingress;
        return true;
    }

    bool attachControllerRotationOwner(
        ControllerRotationBlobStore &store,
        ControllerRotationRecord &record,
        uint8_t *workspace,
        size_t workspace_capacity
    ) {
        if (server_running || client_fd >= 0 || tls != nullptr ||
            tx_length != 0 || controller_rotation_store != nullptr ||
            controller_rotation_record != nullptr || workspace == nullptr ||
            workspace_capacity < kControllerRotationWorkspaceBytes ||
            reinterpret_cast<uintptr_t>(workspace) %
                    alignof(ControllerRotationRecord) != 0 ||
            !controllerRotationRecordValid(record) ||
            record.phase == ControllerRotationPhase::Committed) {
            return false;
        }
        controller_rotation_store = &store;
        controller_rotation_record = &record;
        controller_rotation_workspace = workspace;
        controller_rotation_workspace_capacity = workspace_capacity;
        return true;
    }

    bool attachOwnerRecoveryOwner(
        OwnerRecoveryBlobStore &store,
        OwnerRecoveryRecord &record,
        uint8_t *workspace,
        size_t workspace_capacity
    ) {
        if (server_running || client_fd >= 0 || tls != nullptr ||
            tx_length != 0 || owner_recovery_store != nullptr ||
            owner_recovery_record != nullptr ||
            controller_rotation_workspace != workspace ||
            controller_rotation_workspace_capacity != workspace_capacity ||
            workspace == nullptr ||
            workspace_capacity < kOwnerRecoveryWorkspaceBytes ||
            reinterpret_cast<uintptr_t>(workspace) %
                    alignof(OwnerRecoveryRecord) != 0 ||
            !ownerRecoveryRecordValid(record) ||
            record.phase == OwnerRecoveryPhase::Authorized ||
            record.phase == OwnerRecoveryPhase::WindowOpen) {
            return false;
        }
        owner_recovery_store = &store;
        owner_recovery_record = &record;
        return true;
    }

    bool attachTlsIdentityRotationOwner(
        TlsIdentityRotationBlobStore &rotation_store,
        TlsIdentityCredentialBlobStore &credential_store,
        TlsIdentityRotationRecord &record,
        uint8_t *rotation_workspace,
        size_t rotation_workspace_capacity
    ) {
        if (server_running || client_fd >= 0 || tls != nullptr ||
            tx_length != 0 || tls_identity_rotation_store != nullptr ||
            tls_identity_credential_store != nullptr ||
            tls_identity_rotation_record != nullptr ||
            tls_identity_operation_workspace != nullptr ||
            controller_rotation_workspace != rotation_workspace ||
            controller_rotation_workspace_capacity !=
                rotation_workspace_capacity ||
            rotation_workspace == nullptr ||
            rotation_workspace_capacity < kTlsIdentityRuntimeWorkspaceBytes ||
            !tlsIdentityRotationRecordValid(record)) {
            return false;
        }
        void *operation_workspace = heap_caps_aligned_alloc(
            8U, kTlsRotationOperationWorkspaceBytes,
            MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        if (operation_workspace == nullptr) return false;
        tls_identity_rotation_store = &rotation_store;
        tls_identity_credential_store = &credential_store;
        tls_identity_rotation_record = &record;
        tls_identity_operation_workspace =
            static_cast<uint8_t *>(operation_workspace);
        tls_identity_operation_workspace_capacity =
            kTlsRotationOperationWorkspaceBytes;
        CryptoProvider::secureZero(
            tls_identity_operation_workspace,
            tls_identity_operation_workspace_capacity);
        return true;
    }

    void clearTx() {
#if defined(RANGELINK_INTEGRATION)
        tx_diagnostics.clear();
#endif
        if (tx_buffer != nullptr && tx_capacity != 0) {
            CryptoProvider::secureZero(tx_buffer, tx_capacity);
        }
        tx_length = 0;
        tx_offset = 0;
        tx_kind = TxKind::None;
        core::clearFixedBytes(tx_message_id);
        tx_snapshot_revision = 0;
        cutover_result_write.reset();
    }

    void clearRangingIdentityCache() {
        CryptoProvider::secureZero(
            &auxiliary.ranging_identity_cache,
            sizeof(auxiliary.ranging_identity_cache));
    }

    void closeClient(
        bool apply_peer_cooldown = false,
        bool notify_migration = true
    ) {
        BleRenewalMemoryGate::cancelRuntimeWait();
        BleRenewalMemoryGate::reserveForTlsHandshake(false);
        if (apply_peer_cooldown && active_peer_known &&
            !active_peer_authenticated) {
            peer_cooldowns.recordFailure(
                active_peer_ipv4, now_monotonic_ms);
        }
        if (notify_migration && !suppress_migration_disconnect &&
            migration_transport != nullptr &&
            client_phase == ClientPhase::Migration) {
            (void)migration_transport->disconnect(now_monotonic_ms);
        }
        clearRx();
        clearTx();
        migration_tls_io.clear();
        if (client_fd >= 0) {
            (void)shutdown(client_fd, SHUT_RDWR);
            (void)close(client_fd);
            client_fd = -1;
        }
        if (tls != nullptr) {
            esp_tls_server_session_delete(tls);
            tls = nullptr;
        }
        tls_socket.socket.fd = -1;
        tls_socket.header.reset();
        client_phase = ClientPhase::None;
        phase_started_ms = 0;
        active_peer_ipv4 = 0;
        active_peer_known = false;
        active_peer_authenticated = false;
        core::clearFixedBytes(active_session_nonce);
        clearRangingIdentityCache();
        registration_configured_for_session = false;
        ranging_batch_enabled = false;
        batch_ack_enabled = false;
        pending_batch_sequence = 0;
        result_confirmation_enabled = false;
        deleted_retirement_requested = false;
        deleted_retirement_enabled = false;
        retirement_reconcile_clear = false;
        legacy_sample_mask = 0;
        core::clearFixedBytes(maintenance_session_nonce);
        CryptoProvider::secureZero(
            &maintenance_admission_work,
            sizeof(maintenance_admission_work));
        active_protocol_minor = 0;
        close_after_hello_result = false;
        mark_baseline_after_snapshot = false;
        CryptoProvider::secureZero(reconciliation_intents,
                                   sizeof(reconciliation_intents));
        CryptoProvider::secureZero(
            &pending_snapshot_receipts,
            sizeof(pending_snapshot_receipts));
        pending_snapshot_receipts_valid = false;
        mandatory_snapshot_pending = false;
        core::clearFixedBytes(mandatory_snapshot_correlation);
        force_snapshot = false;
        force_snapshot_has_correlation = false;
        core::clearFixedBytes(force_snapshot_correlation);
        last_sent_board_revision = 0;
        last_heartbeat_ms = 0;
        if (!migration_v4_boundary_latched) {
            CryptoProvider::secureZero(&migration_binding,
                                       sizeof(migration_binding));
            core::clearFixedBytes(migration_operation_id);
        }
        if (cutover_boundary_latched) {
            if (!cutover_result_fully_written &&
                cutover_ingress != nullptr &&
                !core::fixedBytesAreZero(
                    cutover_campaign_operation_id)) {
                cutover_ingress->authenticatedCutoverResultUncertain(
                    cutover_campaign_operation_id);
            }
            // The cutover boundary is a permanent normal-plane latch for
            // this boot.  Closing only the client would allow a fresh Hello
            // to expose PII or attempt a forbidden v4 replay commit.
            discardTransientTelemetry();
            if (listener_fd >= 0) {
                (void)close(listener_fd);
                listener_fd = -1;
            }
            if (mdns_running) {
                MDNS.end();
                mdns_running = false;
            }
            server_running = false;
        }
    }

    void closeClientAfterPeerFailure() {
        closeClient(true);
    }

    void discardTransientTelemetry() {
        // Trust loss must discard every cached phone identity and distance.
        secureDiscardTransientUwbTelemetry(
            latest_samples, sample_pending, next_sample_index);
        clearRangingIdentityCache();
        legacy_sample_mask = 0;
    }

    bool stopAndZeroizeRecord(uint8_t record_index) override {
        const bool stopped = radio_terminator != nullptr &&
            radio_terminator->stopAndZeroizeRecord(record_index);
        // This composite barrier is invoked after the terminal registration is
        // durable but before its operation-result commit. Purge LAN copies on
        // both success and timeout so failure responses cannot retain PII.
        discardTransientTelemetry();
        return stopped;
    }

    void markActivePeerAuthenticated() {
        if (!active_peer_known) return;
        peer_cooldowns.recordAuthenticated(active_peer_ipv4);
        active_peer_authenticated = true;
    }

    void stopServer() {
        closeClient();
        discardTransientTelemetry();
        if (listener_fd >= 0) {
            (void)close(listener_fd);
            listener_fd = -1;
        }
        if (mdns_running) {
            MDNS.end();
            mdns_running = false;
        }
        server_running = false;
        CryptoProvider::secureZero(
            tls_leaf_sha256, sizeof(tls_leaf_sha256));
    }

    bool cacheTlsLeafDigest() {
        CryptoProvider::secureZero(
            tls_leaf_sha256, sizeof(tls_leaf_sha256));
        if (state == nullptr ||
            state->provisioning.tls_certificate_length == 0 ||
            state->provisioning.tls_certificate_length >
                sizeof(state->provisioning.tls_certificate_der)) {
            return false;
        }
        const ByteSpan certificate = {
            state->provisioning.tls_certificate_der,
            state->provisioning.tls_certificate_length};
        if (CryptoProvider::sha256(
                &certificate, 1, tls_leaf_sha256) != CryptoStatus::Ok) {
            CryptoProvider::secureZero(
                tls_leaf_sha256, sizeof(tls_leaf_sha256));
            return false;
        }
        uint8_t aggregate = 0;
        for (size_t index = 0; index < sizeof(tls_leaf_sha256); ++index) {
            aggregate = static_cast<uint8_t>(
                aggregate | tls_leaf_sha256[index]);
        }
        if (aggregate == 0) {
            CryptoProvider::secureZero(
                tls_leaf_sha256, sizeof(tls_leaf_sha256));
            return false;
        }
        return true;
    }

    TlsIdentityCredential *loadProbeTlsCredential() {
        if (tls_identity_rotation_record == nullptr ||
            tls_identity_credential_store == nullptr ||
            tls_identity_operation_workspace == nullptr ||
            (tls_identity_rotation_record->phase !=
                 TlsIdentityRotationPhase::ProbeNew &&
             tls_identity_rotation_record->phase !=
                 TlsIdentityRotationPhase::NewAuthenticated)) {
            return nullptr;
        }
        TlsIdentityCredential *credential =
            reinterpret_cast<TlsIdentityCredential *>(
                tls_identity_operation_workspace +
                kTlsRotationCredentialOffset);
        uint8_t *codec_workspace = tls_identity_operation_workspace +
            kTlsRotationCodecOffset;
        const size_t codec_capacity =
            tls_identity_operation_workspace_capacity -
            kTlsRotationCodecOffset;
        if (loadTlsIdentityCredential(
                *tls_identity_credential_store,
                static_cast<uint8_t>(
                    tls_identity_rotation_record->prepared.generation & 1U),
                tls_identity_rotation_record->prepared,
                *credential, codec_workspace, codec_capacity) !=
            TlsIdentityCredentialStatus::Ok) {
            CryptoProvider::secureZero(
                tls_identity_operation_workspace,
                tls_identity_operation_workspace_capacity);
            return nullptr;
        }
        return credential;
    }

    void updatePairingAdvertisement() {
        if (!mdns_running || pairing_claim == nullptr) return;
        const uint8_t current = pairing_claim->windowOpen(now_monotonic_ms) ? 1
            : state->pairing.pairing_provisioned ? 2 : 0;
        if (!pairing_advertisement.due(current, now_monotonic_ms)) return;
        const bool published = mdns_service_txt_item_set(kLanMdnsService, "_tcp", "pairing",
            current == 2 ? "paired" : current == 1 ? "button" : "closed") == ESP_OK;
        pairing_advertisement.attempted(current, now_monotonic_ms, published);
    }

    bool startMdns() {
        char hostname[32] = {};
        static const char digits[] = "0123456789abcdef";
        memcpy(hostname, "rangelink-", 10);
        for (size_t index = 0; index < 4; ++index) {
            hostname[10 + index * 2U] =
                digits[state->provisioning.board_id.bytes[index] >> 4U];
            hostname[11 + index * 2U] =
                digits[state->provisioning.board_id.bytes[index] & 0x0FU];
        }
        char board_id[24] = {};
        size_t board_id_length = 0;
        if (encodeBase64UrlExact(
                state->provisioning.board_id.bytes,
                sizeof(state->provisioning.board_id.bytes), board_id,
                sizeof(board_id), board_id_length) != LanStatus::Ok ||
            board_id_length != 22) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN mDNS board id failed");
#endif
            return false;
        }
        if (!MDNS.begin(hostname)) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN mDNS begin failed");
#endif
            MDNS.end();
            return false;
        }
        if (!MDNS.addService(kLanMdnsService, "tcp", kProductionLanPort)) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN mDNS service failed");
#endif
            MDNS.end();
            return false;
        }
        MDNS.addServiceTxt(
            kLanMdnsService, "tcp", "board_id",
            static_cast<const char *>(board_id));
        MDNS.addServiceTxt(
            kLanMdnsService, "tcp", "protocol",
            receipt_journal.loaded() &&
                    receipt_journal.record().minor_state ==
                        LanMinorTransitionState::ActiveTarget
                ? "2.1" : "2.0-2.1");
        mdns_running = true;
        pairing_advertisement = PairingAdvertisementRefresh{};
        updatePairingAdvertisement();
        return true;
    }

    bool initializeReceiptState() {
        if (state == nullptr || receipt_store == nullptr ||
            state->board_epoch == 0) {
            return false;
        }
        LanReceiptJournalStatus status = receipt_journal.load(
            *receipt_store);
        if (status == LanReceiptJournalStatus::Empty) {
            status = receipt_journal.initialize(
                *receipt_store, state->board_epoch,
                state->pairing.next_receive_sequence == 0
                    ? 1U : state->pairing.next_receive_sequence);
        }
        if (status != LanReceiptJournalStatus::Ok ||
            receipt_journal.record().receipt_epoch != state->board_epoch) {
            return false;
        }
        if (!recoverPendingMaintenanceAdmission()) return false;
        if (boot_receipt_recovery_evidence != nullptr &&
            boot_receipt_recovery_evidence->
                crossImageMaintenancePresent() &&
            (receipt_journal.hasRetainedEntries() ||
             receipt_journal.record().minor_state ==
                 LanMinorTransitionState::PreparedTarget)) {
            return false;
        }
        // Baseline and PREPARED_TARGET are structurally entry-free. APPLYING
        // recovery is meaningful only after the target minor is durable and
        // active; attempting it earlier would make every fresh 2.0 boot fail
        // the journal's stage guard.
        return receipt_journal.record().minor_state !=
                LanMinorTransitionState::ActiveTarget ||
            receipt_journal.recoverApplying(*receipt_store, *state) ==
                LanReceiptJournalStatus::Ok;
    }

    bool startServer(bool publish_normal_discovery = true) {
        if (server_running) return true;
        if (state == nullptr || tx_buffer == nullptr || tx_capacity < 4U ||
            !state->provisioning.tls_identity_provisioned ||
            state->provisioning.tls_certificate_length == 0 ||
            state->provisioning.tls_private_key_length == 0) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN server precondition failed");
#endif
            return false;
        }
        if (!cacheTlsLeafDigest()) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN TLS digest failed");
#endif
            return false;
        }
        listener_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener_fd < 0) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN socket failed");
#endif
            CryptoProvider::secureZero(
                tls_leaf_sha256, sizeof(tls_leaf_sha256));
            return false;
        }
        int enabled = 1;
        (void)setsockopt(listener_fd, SOL_SOCKET, SO_REUSEADDR,
                         &enabled, sizeof(enabled));
        const int flags = fcntl(listener_fd, F_GETFL, 0);
        if (flags < 0 ||
            fcntl(listener_fd, F_SETFL, flags | O_NONBLOCK) < 0) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN nonblocking failed");
#endif
            stopServer();
            return false;
        }
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_port = htons(kProductionLanPort);
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(listener_fd, reinterpret_cast<sockaddr *>(&address),
                 sizeof(address)) != 0) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN bind failed");
#endif
            stopServer();
            return false;
        }
        if (listen(listener_fd, 1) != 0) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN listen failed");
#endif
            stopServer();
            return false;
        }
        if (publish_normal_discovery && !startMdns()) {
            stopServer();
            return false;
        }
        server_running = true;
        runtime_faulted = false;
        return true;
    }

    void acceptClient() {
        if (!server_running || listener_fd < 0 || client_fd >= 0 || tls != nullptr) return;
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(listener_fd, &readable);
        timeval immediate = {};
        if (select(listener_fd + 1, &readable, nullptr, nullptr, &immediate) <= 0) {
            BleRenewalMemoryGate::reserveForTlsHandshake(false);
            return;
        }
        // A real pending TLS connection gets its larger handshake memory
        // budget first. Retiring renewal never stops either current UWB lease.
        BleRenewalMemoryGate::reserveForTlsHandshake(true);
        if (application != nullptr && !application->prepareForTlsHandshake()) return;
        ScopedBleRuntimeMemoryLease memory_lease;
        if (!memory_lease.valid()) return;
        int accepted = -1;
        uint32_t peer_ipv4 = 0;
        for (size_t attempt = 0; attempt < kCooledPeerDrainLimit; ++attempt) {
            sockaddr_storage address = {};
            socklen_t address_length = sizeof(address);
            accepted = accept(
                listener_fd, reinterpret_cast<sockaddr *>(&address),
                &address_length);
            if (accepted < 0) return;
            if (address.ss_family != AF_INET ||
                address_length < sizeof(sockaddr_in)) {
                (void)close(accepted);
                accepted = -1;
                continue;
            }
            peer_ipv4 = reinterpret_cast<const sockaddr_in *>(&address)
                ->sin_addr.s_addr;
            if (peer_cooldowns.isBlocked(peer_ipv4, now_monotonic_ms)) {
                (void)shutdown(accepted, SHUT_RDWR);
                (void)close(accepted);
                accepted = -1;
                continue;
            }
            break;
        }
        if (accepted < 0) return;
        const int flags = fcntl(accepted, F_GETFL, 0);
        if (flags < 0 || fcntl(accepted, F_SETFL, flags | O_NONBLOCK) < 0) {
            (void)close(accepted);
            return;
        }
        int enabled = 1;
        (void)setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY,
                         &enabled, sizeof(enabled));
        (void)setsockopt(accepted, SOL_SOCKET, SO_KEEPALIVE,
                         &enabled, sizeof(enabled));
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] LAN TLS accepted");
        Serial.printf("[RANGELINK][INTEGRATION] TLS heap phase=0 free=%u minimum=%u\n",
            static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
            static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#endif
        tls = esp_tls_init();
        if (tls == nullptr) {
            (void)close(accepted);
            return;
        }
        esp_tls_cfg_server_t config = {};
        const bool probe_identity_required =
            tls_identity_rotation_record != nullptr &&
            (tls_identity_rotation_record->phase ==
                 TlsIdentityRotationPhase::ProbeNew ||
             tls_identity_rotation_record->phase ==
                 TlsIdentityRotationPhase::NewAuthenticated);
        TlsIdentityCredential *probe_credential =
            probe_identity_required ? loadProbeTlsCredential() : nullptr;
        if (probe_identity_required && probe_credential == nullptr) {
            runtime_faulted = true;
            (void)close(accepted);
            esp_tls_server_session_delete(tls);
            tls = nullptr;
            return;
        }
        config.servercert_buf = probe_credential != nullptr
            ? probe_credential->certificate_der
            : state->provisioning.tls_certificate_der;
        config.servercert_bytes = probe_credential != nullptr
            ? probe_credential->certificate_length
            : state->provisioning.tls_certificate_length;
        config.serverkey_buf = probe_credential != nullptr
            ? probe_credential->private_key_der
            : state->provisioning.tls_private_key_der;
        config.serverkey_bytes = probe_credential != nullptr
            ? probe_credential->private_key_length
            : state->provisioning.tls_private_key_length;
        config.tls_handshake_timeout_ms =
            static_cast<uint32_t>(kHandshakeTimeoutMs);
        const esp_err_t tls_started =
            esp_tls_server_session_init(&config, accepted, tls);
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] LAN TLS initialization completed");
#endif
        if (probe_credential != nullptr) {
            memcpy(tls_leaf_sha256,
                   probe_credential->descriptor.certificate_sha256,
                   sizeof(tls_leaf_sha256));
            CryptoProvider::secureZero(
                tls_identity_operation_workspace,
                tls_identity_operation_workspace_capacity);
        }
        if (tls_started != ESP_OK) {
            (void)close(accepted);
            esp_tls_server_session_delete(tls);
            tls = nullptr;
            return;
        }
        auto *ssl = static_cast<mbedtls_ssl_context *>(esp_tls_get_ssl_context(tls));
        if (ssl == nullptr) {
            (void)close(accepted);
            esp_tls_server_session_delete(tls);
            tls = nullptr;
            return;
        }
        // ESP-TLS retains descriptor ownership. The borrowed BIO adds only a
        // persistent five-byte receive prefix, with unchanged TLS validation.
        tls_socket.socket.fd = accepted;
        tls_socket.header.reset();
        mbedtls_ssl_set_bio(ssl, &tls_socket, BorrowedTlsSocket::send,
                            BorrowedTlsSocket::receive, nullptr);
        client_fd = accepted;
        active_peer_ipv4 = peer_ipv4;
        active_peer_known = true;
        active_peer_authenticated = false;
        client_phase = ClientPhase::Handshaking;
        phase_started_ms = now_monotonic_ms;
    }

    void pumpHandshake() {
        if (client_phase != ClientPhase::Handshaking || tls == nullptr) return;
        ScopedBleRuntimeMemoryLease memory_lease;
        if (!memory_lease.valid()) return;
        if (now_monotonic_ms < phase_started_ms ||
            now_monotonic_ms - phase_started_ms > kHandshakeTimeoutMs) {
            closeClientAfterPeerFailure();
            return;
        }
        const int result = esp_tls_server_session_continue_async(tls);
        if (result == 0) {
            BleRenewalMemoryGate::reserveForTlsHandshake(false);
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN TLS ready");
            Serial.printf("[RANGELINK][INTEGRATION] TLS heap phase=1 free=%u minimum=%u\n",
                static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
                static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#endif
            if (esp_tls_set_conn_state(tls, ESP_TLS_DONE) != ESP_OK) {
                closeClientAfterPeerFailure();
                return;
            }
            client_phase = ClientPhase::AwaitingAuthentication;
            phase_started_ms = now_monotonic_ms;
        } else if (result != ESP_TLS_ERR_SSL_WANT_READ &&
                   result != ESP_TLS_ERR_SSL_WANT_WRITE) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN TLS failed");
#endif
            closeClientAfterPeerFailure();
        }
    }

    bool restoreStateAfterFailure() {
        if (atomic_store->load(*blob_store, *state) == StateCodecStatus::Ok) {
            return true;
        }
        clearPersistentState(*state);
        runtime_faulted = true;
        closeClient();
        return false;
    }

    bool commitState() {
        if (migration_v4_boundary_latched) return false;
        if (atomic_store->commit(*blob_store, *state) == StateCodecStatus::Ok) {
            return true;
        }
        (void)restoreStateAfterFailure();
        return false;
    }

    bool reserveTransmitBlock() {
        if (!state->pairing.pairing_provisioned ||
            state->pairing.next_transmit_sequence == 0 ||
            state->pairing.next_transmit_sequence >
                UINT64_MAX - kTransmitSequenceReservation) return false;
        const uint64_t first = state->pairing.next_transmit_sequence;
        const uint64_t end = first + kTransmitSequenceReservation;
        state->pairing.next_transmit_sequence = end;
        if (!commitState()) return false;
        tx_next_sequence = first;
        tx_reserved_end = end;
        return true;
    }

    bool takeTransmitSequence(uint64_t &output) {
        output = 0;
        if (tx_next_sequence == 0 || tx_next_sequence >= tx_reserved_end) {
            if (!reserveTransmitBlock()) return false;
        }
        output = tx_next_sequence++;
        return output != 0;
    }

    bool makeAuthenticatedEnvelope(
        LanMessageType type,
        const core::RequestId *correlation,
        LanOutboundEnvelope &output
    ) {
        memset(&output, 0, sizeof(output));
        if (now_epoch_ms == 0 || state == nullptr ||
            !state->pairing.pairing_provisioned ||
            core::fixedBytesAreZero(active_session_nonce) ||
            !randomUuid(output.message_id) ||
            !takeTransmitSequence(output.sequence)) return false;
        output.type = type;
        output.protocol_minor = active_protocol_minor;
        output.has_correlation_id = correlation != nullptr;
        if (correlation != nullptr) output.correlation_id = *correlation;
        output.board_id = state->provisioning.board_id;
        output.pairing_credential_id = state->pairing.credential_id;
        output.key_id = state->pairing.key_id;
        output.epoch = state->pairing.epoch;
        output.session_nonce = active_session_nonce;
        output.sent_at_ms = now_epoch_ms;
        output.expires_at_ms = core::saturatingAddMilliseconds(
            now_epoch_ms, kMessageLifetimeMs);
        return true;
    }

    bool makeUpgradeControlEnvelope(
        const LanEnvelope &request,
        LanOutboundEnvelope &output
    ) {
        memset(&output, 0, sizeof(output));
        if (now_epoch_ms == 0 || state == nullptr ||
            request.sequence != rangelink::protocol::kLanControlSequence ||
            !state->pairing.pairing_provisioned ||
            core::fixedBytesAreZero(request.session_nonce) ||
            !randomUuid(output.message_id)) {
            return false;
        }
        output.type = LanMessageType::HelloResult;
        output.protocol_minor = request.protocol_minor;
        output.has_correlation_id = true;
        output.correlation_id = request.message_id;
        output.board_id = state->provisioning.board_id;
        output.pairing_credential_id = state->pairing.credential_id;
        output.key_id = state->pairing.key_id;
        output.epoch = state->pairing.epoch;
        output.sequence = rangelink::protocol::kLanControlSequence;
        output.session_nonce = request.session_nonce;
        output.sent_at_ms = now_epoch_ms;
        output.expires_at_ms = core::saturatingAddMilliseconds(
            now_epoch_ms, kMessageLifetimeMs);
        if (output.expires_at_ms < request.expires_at_ms) {
            output.expires_at_ms = request.expires_at_ms;
        }
        return true;
    }

    bool makeMaintenanceEnvelope(
        const LanEnvelope &request,
        LanMessageType type,
        LanOutboundEnvelope &output
    ) {
        memset(&output, 0, sizeof(output));
        if (now_epoch_ms == 0 || state == nullptr ||
            request.protocol_minor !=
                rangelink::protocol::kLanBaselineMinor ||
            request.sequence == 0 ||
            state->pairing.next_transmit_sequence == 0 ||
            core::fixedBytesAreZero(request.session_nonce) ||
            !randomUuid(output.message_id)) {
            return false;
        }
        output.type = type;
        output.protocol_minor = rangelink::protocol::kLanBaselineMinor;
        output.has_correlation_id = true;
        output.correlation_id = request.message_id;
        output.board_id = state->provisioning.board_id;
        output.pairing_credential_id = state->pairing.credential_id;
        output.key_id = state->pairing.key_id;
        output.epoch = state->pairing.epoch;
        // Cutover is a one-shot maintenance transaction. Its protected
        // request journal binds this high-watermark before the response; the
        // application transmit cursor is neither consumed nor rewritten.
        output.sequence = state->pairing.next_transmit_sequence;
        output.session_nonce = request.session_nonce;
        output.sent_at_ms = now_epoch_ms;
        output.expires_at_ms = core::saturatingAddMilliseconds(
            now_epoch_ms, kMessageLifetimeMs);
        return output.expires_at_ms > output.sent_at_ms;
    }

    bool makeOwnerRecoveryEnvelope(
        const LanEnvelope &request,
        LanMessageType type,
        LanOutboundEnvelope &output
    ) {
        memset(&output, 0, sizeof(output));
        if (now_epoch_ms == 0 || state == nullptr ||
            request.sequence != 0 ||
            core::fixedBytesAreZero(request.session_nonce) ||
            !randomUuid(output.message_id)) {
            return false;
        }
        output.type = type;
        output.protocol_minor = rangelink::protocol::kLanCurrentMinor;
        output.has_correlation_id = true;
        output.correlation_id = request.message_id;
        output.board_id = state->provisioning.board_id;
        output.pairing_credential_id = request.pairing_credential_id;
        output.key_id = request.key_id;
        output.epoch = request.epoch;
        output.sequence = 0;
        output.session_nonce = request.session_nonce;
        output.sent_at_ms = now_epoch_ms;
        output.expires_at_ms = core::saturatingAddMilliseconds(
            now_epoch_ms, kMessageLifetimeMs);
        return output.expires_at_ms > output.sent_at_ms;
    }

    bool beginTx(
        TxKind kind,
        const LanOutboundEnvelope &envelope,
        size_t json_length,
        uint64_t snapshot_revision = 0
    ) {
        if (tx_length != 0 || json_length < 2 ||
            tx_buffer == nullptr || tx_capacity < 4U ||
            json_length > tx_capacity - 4U) return false;
        memmove(tx_buffer + 4, tx_buffer, json_length);
        writeBe32(tx_buffer, static_cast<uint32_t>(json_length));
        tx_length = json_length + 4U;
        tx_offset = 0;
        tx_kind = kind;
        tx_message_id = envelope.message_id;
        tx_snapshot_revision = snapshot_revision;
        if (kind == TxKind::MigrationCutoverResult &&
            !cutover_result_write.begin(tx_length)) {
            clearTx();
            return false;
        }
#if defined(RANGELINK_INTEGRATION)
        tx_diagnostics.begin(diagnosticNowMs(), now_monotonic_ms);
#endif
        return true;
    }

    void onTxComplete(TxKind completed, const core::RequestId &message_id,
                      uint64_t snapshot_revision) {
#if defined(RANGELINK_INTEGRATION)
        if (completed == TxKind::Heartbeat) {
            Serial.printf("[RANGELINK][INTEGRATION] LAN hb stamp=%llu queued=%llu done=%llu\n",
                static_cast<unsigned long long>(tx_diagnostics.stamp_ms),
                static_cast<unsigned long long>(tx_diagnostics.queued_ms),
                static_cast<unsigned long long>(diagnosticNowMs()));
        }
#endif
        if (completed == TxKind::TelemetryBatchConfiguration) {
            ranging_batch_enabled = true;
#if defined(RANGELINK_INTEGRATION)
            if (batch_ack_enabled) Serial.println("[RANGELINK][INTEGRATION] LAN batch flow=4");
#endif
            deleted_retirement_enabled = deleted_retirement_requested && retirement_reconcile_clear;
            legacy_sample_mask = 0;
        } else if (completed == TxKind::HelloResult) {
            if (close_after_hello_result) {
                closeClient();
                return;
            }
            mandatory_snapshot_pending = true;
            mandatory_snapshot_correlation = message_id;
        } else if (completed == TxKind::MandatorySnapshot) {
            if (mark_baseline_after_snapshot) {
                if (receipt_store == nullptr ||
                    receipt_journal.markBaselineCompatibilityEstablished(
                        *receipt_store) != LanReceiptJournalStatus::Ok) {
                    runtime_faulted = true;
                    closeClient();
                    return;
                }
                mark_baseline_after_snapshot = false;
            }
            mandatory_snapshot_pending = false;
            core::clearFixedBytes(mandatory_snapshot_correlation);
            retirement_reconcile_clear = pending_snapshot_receipts_valid &&
                pending_snapshot_receipts.receipt_count == 0;
            CryptoProvider::secureZero(
                &pending_snapshot_receipts,
                sizeof(pending_snapshot_receipts));
            pending_snapshot_receipts_valid = false;
            client_phase = ClientPhase::Authenticated;
            phase_started_ms = now_monotonic_ms;
            last_sample_stream_sent_ms = now_monotonic_ms;
            last_sent_board_revision = snapshot_revision;
            last_heartbeat_ms = now_monotonic_ms;
        } else if (completed == TxKind::Snapshot) {
            force_snapshot = false;
            force_snapshot_has_correlation = false;
            core::clearFixedBytes(force_snapshot_correlation);
            last_sent_board_revision = snapshot_revision;
        } else if (completed == TxKind::RegistrationResult ||
                   completed == TxKind::ThresholdResult) {
            force_snapshot = true;
            force_snapshot_has_correlation = true;
            force_snapshot_correlation = message_id;
        } else if (completed == TxKind::Heartbeat) {
            last_heartbeat_ms = now_monotonic_ms;
#if defined(RANGELINK_INTEGRATION)
            diagnostic::heartbeat(static_cast<uint32_t>(now_monotonic_ms));
#endif
        } else if (completed == TxKind::ControllerRotationCommitResult) {
            controller_rotation_restart_requested = true;
            closeClient();
        } else if (completed == TxKind::OwnerRecoveryChallengeResult) {
            phase_started_ms = now_monotonic_ms;
        } else if (completed == TxKind::OwnerRecoveryAuthorizeResult) {
            owner_recovery_restart_requested = true;
            closeClient();
        } else if (completed == TxKind::TlsIdentityRotationRestartResult) {
            tls_identity_rotation_restart_requested = true;
            closeClient();
        } else if (completed == TxKind::MigrationCutoverResult) {
            if (cutover_ingress != nullptr &&
                cutover_boundary_latched &&
                !core::fixedBytesAreZero(
                    cutover_campaign_operation_id)) {
                cutover_ingress->authenticatedCutoverResultWritten(
                    cutover_campaign_operation_id);
            }
            cutover_result_fully_written = true;
            // Completion means the complete length-prefixed response reached
            // the TLS writer.  A partial write reaches closeClient() instead
            // and deliberately does not issue this callback.
            closeClient(false, false);
        }
    }

    void pumpWrite() {
        if (tls == nullptr || tx_length == 0) return;
        ScopedTlsRecordMemoryLease memory_lease;
        writeQueuedFrame(memory_lease);
    }

    void writeQueuedFrame(const ScopedTlsRecordMemoryLease &memory_lease) {
        if (!memory_lease.valid()) {
#if defined(RANGELINK_INTEGRATION)
            ++tx_diagnostics.gate;
#endif
            return;
        }
#if defined(RANGELINK_INTEGRATION)
        tx_diagnostics.attempt(diagnosticNowMs());
        const uint32_t write_started_us = micros();
#endif
        const ssize_t written = esp_tls_conn_write(
            tls, tx_buffer + tx_offset, tx_length - tx_offset);
#if defined(RANGELINK_INTEGRATION)
        tx_diagnostics.result(written, isWantIo(written), micros() - write_started_us);
#endif
        if (tx_kind == TxKind::MigrationCutoverResult) {
            const Role1CutoverParkingResultWriteStatus observed =
                cutover_result_write.observe(
                    static_cast<int64_t>(written), isWantIo(written));
            if (observed ==
                    Role1CutoverParkingResultWriteStatus::Pending ||
                observed ==
                    Role1CutoverParkingResultWriteStatus::WouldBlock) {
                tx_offset = cutover_result_write.written();
                return;
            }
            if (observed ==
                Role1CutoverParkingResultWriteStatus::ExactFullWrite) {
                tx_offset = tx_length;
                const TxKind completed = tx_kind;
                const core::RequestId message_id = tx_message_id;
                const uint64_t snapshot_revision = tx_snapshot_revision;
#if defined(RANGELINK_INTEGRATION)
                tx_diagnostics.complete(diagnosticNowMs());
#endif
                clearTx();
                onTxComplete(completed, message_id, snapshot_revision);
                return;
            }
            closeClient();
            return;
        }
        if (written > 0) {
            tx_offset += static_cast<size_t>(written);
            if (tx_offset == tx_length) {
                const TxKind completed = tx_kind;
                const core::RequestId message_id = tx_message_id;
                const uint64_t snapshot_revision = tx_snapshot_revision;
#if defined(RANGELINK_INTEGRATION)
                tx_diagnostics.complete(diagnosticNowMs());
#endif
                clearTx();
                onTxComplete(completed, message_id, snapshot_revision);
            }
        } else if (written == 0 || !isWantIo(written)) {
#if defined(RANGELINK_INTEGRATION)
            diagnostic::tlsFailure(false, static_cast<int32_t>(written));
            Serial.printf("[RANGELINK][INTEGRATION] TLS IO write result=%d bytes=%u free=%u largest=%u\n",
                static_cast<int>(written), static_cast<unsigned>(tx_length - tx_offset),
                static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
                static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#endif
            if (tx_kind == TxKind::ControllerRotationCommitResult) {
                controller_rotation_restart_requested = true;
            } else if (tx_kind == TxKind::OwnerRecoveryAuthorizeResult) {
                owner_recovery_restart_requested = true;
            } else if (tx_kind ==
                       TxKind::TlsIdentityRotationRestartResult) {
                tls_identity_rotation_restart_requested = true;
            }
            closeClient();
        }
    }

    bool hashTransportEnvelope(
        const uint8_t *body,
        size_t length,
        uint8_t output[32]
    ) {
        const ByteSpan span = {body, length};
        return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
    }

    bool encodeFixed16(
        const core::FixedBytes<16> &value,
        char output[23]
    ) {
        size_t length = 0;
        return encodeBase64UrlExact(
            value.bytes, sizeof(value.bytes), output, 23, length) ==
                LanStatus::Ok &&
            length == 22;
    }

    bool ensureCachedSessionIdentity(
        const LanOutboundEnvelope &envelope,
        const LanSessionIdentityStrings *&output
    ) {
        CachedLanSessionIdentity &cache =
            auxiliary.ranging_identity_cache.session;
        if (cache.valid &&
            core::fixedBytesEqual(cache.board_id, envelope.board_id) &&
            core::fixedBytesEqual(cache.pairing_credential_id,
                                  envelope.pairing_credential_id) &&
            core::fixedBytesEqual(cache.session_nonce,
                                  envelope.session_nonce)) {
            output = &cache.encoded;
            return true;
        }
        CryptoProvider::secureZero(&cache, sizeof(cache));
        cache.board_id = envelope.board_id;
        cache.pairing_credential_id = envelope.pairing_credential_id;
        cache.session_nonce = envelope.session_nonce;
        if (!encodeFixed16(envelope.board_id, cache.encoded.board_id) ||
            !encodeFixed16(envelope.pairing_credential_id,
                           cache.encoded.pairing_credential_id) ||
            !encodeFixed16(envelope.session_nonce,
                           cache.encoded.session_nonce)) {
            CryptoProvider::secureZero(&cache, sizeof(cache));
            output = nullptr;
            return false;
        }
        cache.encoded.valid = true;
        cache.valid = true;
        output = &cache.encoded;
        return true;
    }

    bool ensureCachedRecordIdentity(
        uint8_t index,
        const PersistentRegistration &record,
        const LanRecordIdentityStrings *&output
    ) {
        CachedLanRecordIdentity &cache =
            auxiliary.ranging_identity_cache.records[index];
        if (cache.valid &&
            cache.status_generation == record.status_generation &&
            cache.credential_generation == record.credential_generation &&
            cache.policy_revision == record.policy_revision &&
            core::fixedBytesEqual(cache.board_id,
                                  state->provisioning.board_id) &&
            core::fixedBytesEqual(cache.registration_id,
                                  record.registration_id) &&
            core::fixedBytesEqual(cache.device_id, record.device_id)) {
            output = &cache.encoded;
            return true;
        }
        CryptoProvider::secureZero(&cache, sizeof(cache));
        cache.board_id = state->provisioning.board_id;
        cache.registration_id = record.registration_id;
        cache.device_id = record.device_id;
        cache.status_generation = record.status_generation;
        cache.credential_generation = record.credential_generation;
        cache.policy_revision = record.policy_revision;
        core::RequestId record_id = {};
        if (makeLanRecordId(
                state->provisioning.board_id, record.registration_id,
                record_id) != LanStatus::Ok ||
            formatLowercaseUuid(
                record_id, cache.encoded.record_id) != LanStatus::Ok ||
            !encodeFixed16(
                record.registration_id, cache.encoded.registration_id) ||
            !encodeFixed16(record.device_id, cache.encoded.device_id)) {
            CryptoProvider::secureZero(&record_id, sizeof(record_id));
            CryptoProvider::secureZero(&cache, sizeof(cache));
            output = nullptr;
            return false;
        }
        CryptoProvider::secureZero(&record_id, sizeof(record_id));
        cache.encoded.valid = true;
        cache.valid = true;
        output = &cache.encoded;
        return true;
    }

    bool buildUpgradeTransitionDescriptor(
        const LanEnvelope &envelope,
        const HelloRequest &request,
        LanUpgradeTransitionDescriptor &output
    ) {
        CryptoProvider::secureZero(&output, sizeof(output));
        if (!request.has_upgrade_transition ||
            envelope.sequence != rangelink::protocol::kLanControlSequence ||
            state == nullptr || !state->pairing.pairing_provisioned ||
            request.credential_generation !=
                state->pairing.credential_generation ||
            envelope.epoch != state->board_epoch ||
            receipt_journal.record().receipt_epoch != envelope.epoch) {
            return false;
        }
        uint8_t expected_hash[32] = {};
        const bool valid_hash = hashLanUpgradeTransitionCanonical(
                envelope, request, expected_hash) == LanStatus::Ok &&
            CryptoProvider::constantTimeEqual(
                expected_hash, request.transition_hash,
                sizeof(expected_hash));
        CryptoProvider::secureZero(expected_hash, sizeof(expected_hash));
        if (!valid_hash) return false;
        output.valid = true;
        output.transition_id = request.transition_id;
        memcpy(output.transition_hash, request.transition_hash,
               sizeof(output.transition_hash));
        output.controller_epoch = request.controller_epoch;
        output.controller_generation = request.controller_generation;
        output.board_epoch = envelope.epoch;
        output.key_id = envelope.key_id;
        output.credential_generation = request.credential_generation;
        output.receipt_epoch = receipt_journal.record().receipt_epoch;
        output.baseline_minor = rangelink::protocol::kLanBaselineMinor;
        output.target_minor = rangelink::protocol::kLanCurrentMinor;
        return true;
    }

    bool envelopeMatchesAuthenticatedSession(const LanEnvelope &envelope) {
        return client_phase == ClientPhase::Authenticated &&
            envelope.protocol_major == rangelink::protocol::kLanMajor &&
            envelope.protocol_minor == active_protocol_minor &&
            core::fixedBytesEqual(envelope.board_id,
                                  state->provisioning.board_id) &&
            core::fixedBytesEqual(envelope.pairing_credential_id,
                                  state->pairing.credential_id) &&
            envelope.key_id == state->pairing.key_id &&
            envelope.epoch == state->pairing.epoch &&
            core::fixedBytesEqual(envelope.session_nonce,
                                  active_session_nonce);
    }

    bool maintenancePlaneAvailable() const {
        if (receipt_store == nullptr || !receipt_journal.loaded() ||
            receipt_journal.quarantined()) {
            return false;
        }
        const LanMinorTransitionState minor_state =
            receipt_journal.record().minor_state;
        return !receipt_journal.hasRetainedEntries() &&
            (minor_state == LanMinorTransitionState::ActiveBaseline ||
             minor_state == LanMinorTransitionState::ActiveTarget);
    }

    bool hashCurrentPersistentState(uint8_t output[32]) {
        if (output == nullptr) return false;
        CryptoProvider::secureZero(output, 32);
        if (state == nullptr || atomic_store == nullptr ||
            !atomic_store->loaded() || atomic_store->quarantined()) {
            return false;
        }
        AtomicPersistentStore::ScratchLease scratch =
            atomic_store->acquireScratchLease();
        size_t encoded_length = 0;
        if (!scratch.valid() ||
            encodePersistentState(
                *state, scratch.data(), scratch.capacity(),
                encoded_length) != StateCodecStatus::Ok ||
            encoded_length == 0) {
            return false;
        }
        const ByteSpan span = {scratch.data(), encoded_length};
        return CryptoProvider::sha256(&span, 1, output) ==
            CryptoStatus::Ok;
    }

    bool admitDirectMaintenanceRequest(
        const LanEnvelope &envelope,
        const core::RequestId &campaign_operation_id,
        const core::RequestId &attempt_operation_id,
        const uint8_t request_hash[32],
        const uint8_t artifact_hash[32],
        LanMaintenanceOperationKind operation_kind,
        bool downstream_anchor_present,
        const uint8_t downstream_anchor_hash[32],
        LanMaintenanceAdmission &admission
    ) {
        CryptoProvider::secureZero(&admission, sizeof(admission));
        if (request_hash == nullptr || artifact_hash == nullptr ||
            downstream_anchor_hash == nullptr || receipt_store == nullptr ||
            !maintenancePlaneAvailable() || state == nullptr ||
            state->storage_generation == 0 ||
            state->pairing.next_receive_sequence == 0 ||
            state->pairing.next_transmit_sequence == 0) {
            return false;
        }
        admission.occupied = true;
        admission.operation_kind = operation_kind;
        admission.stage =
            LanMaintenanceAdmissionStage::AdmittedPending;
        admission.downstream_anchor_present =
            downstream_anchor_present;
        admission.request_sequence = envelope.sequence;
        admission.pre_storage_generation = state->storage_generation;
        admission.pre_application_receive_sequence =
            state->pairing.next_receive_sequence;
        admission.pre_application_transmit_sequence =
            state->pairing.next_transmit_sequence;
        admission.message_id = envelope.message_id;
        admission.campaign_operation_id = campaign_operation_id;
        admission.attempt_operation_id = attempt_operation_id;
        admission.board_id = envelope.board_id;
        admission.pairing_credential_id =
            envelope.pairing_credential_id;
        admission.session_nonce = envelope.session_nonce;
        admission.key_id = envelope.key_id;
        admission.credential_generation =
            state->pairing.credential_generation;
        admission.credential_epoch = envelope.epoch;
        memcpy(admission.canonical_request_hash, request_hash,
               sizeof(admission.canonical_request_hash));
        memcpy(admission.artifact_hash, artifact_hash,
               sizeof(admission.artifact_hash));
        memcpy(admission.downstream_anchor_hash,
               downstream_anchor_hash,
               sizeof(admission.downstream_anchor_hash));
        if (!hashCurrentPersistentState(
                admission.pre_persistent_state_hash)) {
            CryptoProvider::secureZero(&admission, sizeof(admission));
            return false;
        }
        const LanReceiptJournalStatus status =
            receipt_journal.admitMaintenanceRequest(
                *receipt_store, admission);
        const LanMaintenanceAdmission &admitted =
            receipt_journal.record().maintenance_admission;
        const bool exact = status == LanReceiptJournalStatus::Ok &&
            admitted.occupied &&
            admitted.stage ==
                LanMaintenanceAdmissionStage::AdmittedPending &&
            admitted.operation_kind == operation_kind &&
            admitted.request_sequence == envelope.sequence &&
            core::fixedBytesEqual(
                admitted.message_id, envelope.message_id) &&
            core::fixedBytesEqual(
                admitted.campaign_operation_id,
                campaign_operation_id) &&
            core::fixedBytesEqual(
                admitted.attempt_operation_id,
                attempt_operation_id) &&
            core::fixedBytesEqual(
                admitted.board_id, envelope.board_id) &&
            core::fixedBytesEqual(
                admitted.pairing_credential_id,
                envelope.pairing_credential_id) &&
            admitted.key_id == envelope.key_id &&
            admitted.credential_epoch == envelope.epoch &&
            CryptoProvider::constantTimeEqual(
                admitted.canonical_request_hash, request_hash,
                sizeof(admitted.canonical_request_hash)) &&
            CryptoProvider::constantTimeEqual(
                admitted.artifact_hash, artifact_hash,
                sizeof(admitted.artifact_hash));
        if (exact) admission = admitted;
        if (!exact) {
            CryptoProvider::secureZero(&admission, sizeof(admission));
        }
        return exact;
    }

    bool maintenancePreStateMatches(
        const LanMaintenanceAdmission &admission
    ) {
        if (state == nullptr ||
            state->storage_generation !=
                admission.pre_storage_generation ||
            state->pairing.next_receive_sequence !=
                admission.pre_application_receive_sequence ||
            state->pairing.next_transmit_sequence !=
                admission.pre_application_transmit_sequence) {
            return false;
        }
        uint8_t current_hash[32] = {};
        const bool exact = hashCurrentPersistentState(current_hash) &&
            CryptoProvider::constantTimeEqual(
                current_hash, admission.pre_persistent_state_hash,
                sizeof(current_hash));
        CryptoProvider::secureZero(current_hash, sizeof(current_hash));
        return exact;
    }

    bool completePendingMaintenanceAdmission(
        const LanMaintenanceAdmission &admission
    ) {
        if (receipt_store == nullptr ||
            admission.stage !=
                LanMaintenanceAdmissionStage::AdmittedPending) {
            return false;
        }
        uint8_t downstream_hash[32] = {};
        LanMaintenanceAdmissionStage terminal_stage =
            static_cast<LanMaintenanceAdmissionStage>(0);
        bool exact = false;
        if (admission.operation_kind ==
                LanMaintenanceOperationKind::MigrationOpen) {
            terminal_stage =
                LanMaintenanceAdmissionStage::OpenHandoffCommitted;
            exact = migration_transport != nullptr
                ? migration_transport->initialOpenCommitEvidence(
                      admission.campaign_operation_id,
                      admission.attempt_operation_id,
                      admission.artifact_hash, downstream_hash)
                : boot_receipt_recovery_evidence != nullptr &&
                    boot_receipt_recovery_evidence->
                        migrationOpenCommitEvidence(
                            admission, downstream_hash);
        } else if (admission.operation_kind ==
                       LanMaintenanceOperationKind::MigrationCutover) {
            terminal_stage =
                LanMaintenanceAdmissionStage::CutoverTerminal;
            exact = cutover_ingress != nullptr
                ? cutover_ingress->maintenanceAdmissionCommitEvidence(
                      admission, downstream_hash)
                : boot_receipt_recovery_evidence != nullptr &&
                    boot_receipt_recovery_evidence->
                        migrationCutoverCommitEvidence(
                            admission, downstream_hash);
        }
        const bool committed = exact &&
            receipt_journal.completeMaintenanceAdmission(
                *receipt_store, admission, terminal_stage,
                downstream_hash) == LanReceiptJournalStatus::Ok;
        CryptoProvider::secureZero(
            downstream_hash, sizeof(downstream_hash));
        return committed;
    }

    bool recoverPendingMaintenanceAdmission() {
        if (!receipt_journal.loaded() || receipt_journal.quarantined() ||
            receipt_store == nullptr) {
            return false;
        }
        const LanMaintenanceAdmission &admission =
            receipt_journal.record().maintenance_admission;
        if (!admission.occupied ||
            admission.stage !=
                LanMaintenanceAdmissionStage::AdmittedPending) {
            return true;
        }
        if (completePendingMaintenanceAdmission(admission)) return true;
        if (!maintenancePreStateMatches(admission)) return false;

        bool downstream_present = false;
        uint8_t downstream_hash[32] = {};
        bool observed = false;
        if (admission.operation_kind ==
                LanMaintenanceOperationKind::MigrationOpen) {
            observed = migration_transport != nullptr
                ? migration_transport->initialOpenJournalAbsent()
                : boot_receipt_recovery_evidence != nullptr &&
                    boot_receipt_recovery_evidence->
                        migrationOpenJournalAbsent();
        } else if (admission.operation_kind ==
                       LanMaintenanceOperationKind::MigrationCutover) {
            observed = cutover_ingress != nullptr
                ? cutover_ingress->maintenanceAdmissionDownstreamAnchor(
                      downstream_present, downstream_hash)
                : boot_receipt_recovery_evidence != nullptr &&
                    boot_receipt_recovery_evidence->
                        migrationCutoverDownstreamAnchor(
                            downstream_present, downstream_hash);
        }
        const bool anchor_exact = observed &&
            downstream_present ==
                admission.downstream_anchor_present &&
            (!downstream_present ||
             CryptoProvider::constantTimeEqual(
                 downstream_hash, admission.downstream_anchor_hash,
                 sizeof(downstream_hash)));
        CryptoProvider::secureZero(
            downstream_hash, sizeof(downstream_hash));
        if (!anchor_exact) return false;
        LanMaintenanceAbortEvidence evidence = {};
        evidence.storage_generation = state->storage_generation;
        evidence.application_receive_sequence =
            state->pairing.next_receive_sequence;
        evidence.application_transmit_sequence =
            state->pairing.next_transmit_sequence;
        evidence.downstream_anchor_present = downstream_present;
        memcpy(evidence.persistent_state_hash,
               admission.pre_persistent_state_hash,
               sizeof(evidence.persistent_state_hash));
        memcpy(evidence.downstream_anchor_hash,
               admission.downstream_anchor_hash,
               sizeof(evidence.downstream_anchor_hash));
        const bool aborted =
            receipt_journal.abortPendingMaintenanceAdmission(
                *receipt_store, admission, evidence) ==
            LanReceiptJournalStatus::Ok;
        CryptoProvider::secureZero(&evidence, sizeof(evidence));
        return aborted;
    }

    bool bindingMatchesLiveMaintenanceOrLegacySession(
        const Role1MigrationAuthenticatedSessionBinding &binding
    ) const {
        if (client_phase == ClientPhase::MaintenanceAuthenticated) {
            return core::fixedBytesEqual(
                binding.session_nonce, maintenance_session_nonce);
        }
        return client_phase == ClientPhase::Authenticated &&
            active_protocol_minor ==
                rangelink::protocol::kLanBaselineMinor &&
            receipt_journal.record().minor_state ==
                LanMinorTransitionState::ActiveBaseline &&
            core::fixedBytesEqual(
                binding.session_nonce, active_session_nonce);
    }

    bool recordInboundResult(
        const LanEnvelope &envelope,
        const uint8_t transport_hash[32],
        LanMessageType response_type,
        uint64_t result_generation
    ) {
        if (recordLanResult(
                *state, envelope, transport_hash,
                static_cast<uint16_t>(response_type), result_generation) !=
            LanStatus::Ok) return false;
        return commitState();
    }

    bool buildError(
        const LanEnvelope &request,
        LanStatus status
    ) {
        LanOutboundEnvelope envelope = {};
        if (!makeAuthenticatedEnvelope(
                LanMessageType::Error, &request.message_id, envelope)) {
            return false;
        }
        size_t length = 0;
        const LanStatus serialized = serializeLanError(
            envelope, request.message_id, statusCode(status),
            statusRetryable(status), "authenticated request rejected",
            tx_buffer, tx_capacity - 4U, length);
        return serialized == LanStatus::Ok &&
            beginTx(TxKind::Error, envelope, length);
    }

    bool commitPairingReplacement(const PersistentPairing &candidate) {
        ControllerRotationRequest request = {};
        ControllerRotationRecord next = {};
        memcpy(request.rotation_id, candidate.credential_id.bytes, 16);
        memcpy(request.candidate.credential_id, candidate.credential_id.bytes, 16);
        memcpy(request.candidate.proof_key, candidate.token_verifier, 32);
        request.candidate.key_id = candidate.key_id;
        request.candidate.generation = candidate.credential_generation;
        const bool prepared = controller_rotation_record != nullptr &&
            computeControllerRotationHash(*controller_rotation_record, request,
                request.rotation_hash) == ControllerRotationStatus::Advanced &&
            commitPhysicalControllerReplacement(*controller_rotation_record,
                request, next) == ControllerRotationStatus::Advanced;
        CryptoProvider::secureZero(&request, sizeof(request));
        if (!prepared) return false;
        const bool durable = commitControllerRotationRecord(*controller_rotation_record, next);
        CryptoProvider::secureZero(&next, sizeof(next));
        ControllerRotationRuntimeResult reconciled = {};
        EspPersistentControllerAuthorityStateStore authority(*state, *atomic_store, *blob_store);
        const bool committed = durable && reconcileControllerRotationRuntimeInto(
            *controller_rotation_store, authority, controller_rotation_workspace,
            controller_rotation_workspace_capacity, reconciled) ==
                ControllerRotationRuntimeStatus::ReconciledCommitted;
        if (committed) *controller_rotation_record = reconciled.record;
        CryptoProvider::secureZero(&reconciled, sizeof(reconciled));
        if (!committed) {
            runtime_faulted = true;
            controller_rotation_restart_requested = true;
        }
        return committed;
    }

    void processClaim(
        const LanEnvelope &envelope,
        const uint8_t *body,
        size_t length
    ) {
        const bool physical_bootstrap = now_epoch_ms == 0 && trusted_clock != nullptr &&
            trusted_clock->trustState() != TrustedTimeState::RollbackDetected;
        if (client_phase != ClientPhase::AwaitingAuthentication ||
            (now_epoch_ms == 0 && !physical_bootstrap) ||
            !core::fixedBytesEqual(envelope.board_id,
                                   state->provisioning.board_id) ||
            validateLanSecretFieldPlacement(envelope) != LanStatus::Ok ||
            (now_epoch_ms != 0 &&
             validateLanFreshness(envelope, now_epoch_ms) != LanStatus::Ok)) {
            closeClientAfterPeerFailure();
            return;
        }
        PairingClaimRequest request = {};
        if (parsePairingClaimRequest(envelope, request) != LanStatus::Ok) {
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClientAfterPeerFailure();
            return;
        }
        const bool replacing = state->pairing.pairing_provisioned;
        if (replacing && (!receipt_journal.loaded() || receipt_journal.quarantined() ||
            receipt_journal.record().minor_state == LanMinorTransitionState::PreparedTarget ||
            (receipt_journal.record().maintenance_admission.occupied &&
             receipt_journal.record().maintenance_admission.stage ==
                 LanMaintenanceAdmissionStage::AdmittedPending))) {
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClientAfterPeerFailure();
            return;
        }
        // The optional replacement adapter is needed only during a claim;
        // keep it off the bridge's permanently allocated memory budget.
        struct ReplacementCommitter final : PairingReplacementCommitter {
            Impl &bridge;
            explicit ReplacementCommitter(Impl &value) : bridge(value) {}
            bool commitPairingReplacement(const PersistentPairing &candidate) override {
                return bridge.commitPairingReplacement(candidate);
            }
        } replacement_committer(*this);
        PairingReplacementCommitter *committer = controller_rotation_record != nullptr
            ? &replacement_committer : nullptr;
        PairingClaimResult result = {};
        const LanStatus claimed = now_epoch_ms == 0
            ? pairing_claim->claimPhysicalBootstrap(
                *state, *atomic_store, *blob_store, envelope,
                now_monotonic_ms, result, committer)
            : pairing_claim->claim(
                *state, *atomic_store, *blob_store, request,
                now_monotonic_ms, now_epoch_ms, result, committer);
        CryptoProvider::secureZero(request.claim_code,
                                   sizeof(request.claim_code));
        if (claimed != LanStatus::Ok) {
            CryptoProvider::secureZero(&result, sizeof(result));
            closeClientAfterPeerFailure();
            return;
        }
        // Retire old command receipts only after the new controller authority
        // is durable, and before exposing its token/resume floor to the Hub.
        if (replacing && receipt_journal.retireForPhysicalPairing(
                *receipt_store, state->pairing, request.physical_button) !=
                    LanReceiptJournalStatus::Ok) {
            CryptoProvider::secureZero(&result, sizeof(result));
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClient();
            return;
        }
        if (receipt_journal.record().minor_state == LanMinorTransitionState::ActiveTarget) {
            result.has_lan_resume = true;
            result.lan_protocol_minor = 1;
            result.receipt_epoch = receipt_journal.record().receipt_epoch;
            result.receipt_generation = receipt_journal.record().receipt_generation;
        }
        tx_next_sequence = 0;
        tx_reserved_end = 0;
        LanOutboundEnvelope response = {};
        response.type = LanMessageType::PairingClaimResult;
        if (!randomUuid(response.message_id)) {
            CryptoProvider::secureZero(&result, sizeof(result));
            closeClient();
            return;
        }
        response.has_correlation_id = true;
        response.correlation_id = envelope.message_id;
        response.board_id = state->provisioning.board_id;
        response.pairing_credential_id = result.pairing_credential_id;
        response.key_id = result.key_id;
        response.epoch = 0;
        response.sequence = 0;
        response.session_nonce = request.challenge_nonce;
        response.sent_at_ms = result.claimed_at_ms;
        response.expires_at_ms = core::saturatingAddMilliseconds(
            result.claimed_at_ms, kMessageLifetimeMs);
        size_t json_length = 0;
        const LanStatus serialized = serializePairingClaimResult(
            response, result, request.challenge_nonce, tx_buffer,
            tx_capacity - 4U, json_length);
        CryptoProvider::secureZero(&result, sizeof(result));
        CryptoProvider::secureZero(&request, sizeof(request));
        if (serialized != LanStatus::Ok ||
            !beginTx(TxKind::PairingClaimResult, response, json_length)) {
            closeClient();
        }
        (void)body;
        (void)length;
    }

    void processUpgradeControl(
        const LanEnvelope &envelope,
        const HelloRequest &request
    ) {
        LanUpgradeTransitionDescriptor transition = {};
        if (!buildUpgradeTransitionDescriptor(
                envelope, request, transition) ||
            validateLanFreshness(envelope, now_epoch_ms) != LanStatus::Ok) {
            CryptoProvider::secureZero(&transition, sizeof(transition));
            closeClientAfterPeerFailure();
            return;
        }
        markActivePeerAuthenticated();

        LanReceiptJournalStatus persisted =
            LanReceiptJournalStatus::InvalidArgument;
        if (envelope.protocol_minor ==
                rangelink::protocol::kLanBaselineMinor) {
            persisted = receipt_journal.prepareTarget(
                *receipt_store, transition);
        } else if (envelope.protocol_minor ==
                       rangelink::protocol::kLanCurrentMinor) {
            persisted = receipt_journal.activateTarget(
                *receipt_store, transition);
        }
        if (persisted != LanReceiptJournalStatus::Ok) {
            if (persisted != LanReceiptJournalStatus::InvalidArgument &&
                persisted != LanReceiptJournalStatus::IdempotencyConflict &&
                persisted != LanReceiptJournalStatus::StageViolation &&
                persisted != LanReceiptJournalStatus::DowngradeForbidden) {
                runtime_faulted = true;
            }
            CryptoProvider::secureZero(&transition, sizeof(transition));
            closeClient();
            return;
        }

        const LanMinorTransitionState durable_phase =
            receipt_journal.record().minor_state;
        if ((durable_phase != LanMinorTransitionState::PreparedTarget &&
             durable_phase != LanMinorTransitionState::ActiveTarget) ||
            (envelope.protocol_minor ==
                 rangelink::protocol::kLanCurrentMinor &&
             durable_phase != LanMinorTransitionState::ActiveTarget)) {
            CryptoProvider::secureZero(&transition, sizeof(transition));
            closeClient();
            return;
        }

        active_session_nonce = envelope.session_nonce;
        active_protocol_minor = envelope.protocol_minor;
        close_after_hello_result = true;
        mark_baseline_after_snapshot = false;
        CryptoProvider::secureZero(
            &pending_snapshot_receipts,
            sizeof(pending_snapshot_receipts));
        pending_snapshot_receipts_valid = false;

        LanOutboundEnvelope response = {};
        LanHelloResultNegotiation negotiation = {};
        size_t json_length = 0;
        if (!makeUpgradeControlEnvelope(envelope, response)) {
            CryptoProvider::secureZero(&transition, sizeof(transition));
            closeClient();
            return;
        }
        negotiation.supported_protocol.range_form = true;
        negotiation.supported_protocol.major =
            rangelink::protocol::kLanMajor;
        negotiation.supported_protocol.baseline_minor =
            rangelink::protocol::kLanBaselineMinor;
        negotiation.supported_protocol.maximum_minor =
            rangelink::protocol::kLanCurrentMinor;
        negotiation.has_selected_protocol = true;
        negotiation.selected_minor = rangelink::protocol::kLanCurrentMinor;
        negotiation.receipt_epoch = receipt_journal.record().receipt_epoch;
        negotiation.has_upgrade_transition = true;
        negotiation.upgrade_transition = transition;
        negotiation.transition_state = durable_phase;
        const LanStatus serialized = serializeHelloResultNegotiated(
            response, request.challenge_nonce, state->board_revision,
            state->pairing.credential_generation, negotiation, tx_buffer,
            tx_capacity - 4U, json_length);
        const size_t maximum_result = envelope.protocol_minor ==
                rangelink::protocol::kLanBaselineMinor
            ? rangelink::protocol::kLanMaxCanonicalControlHelloResultMinor0Bytes
            : rangelink::protocol::kLanMaxCanonicalControlHelloResultMinor1Bytes;
        CryptoProvider::secureZero(&transition, sizeof(transition));
        CryptoProvider::secureZero(&negotiation, sizeof(negotiation));
        if (serialized != LanStatus::Ok || json_length > maximum_result ||
            !beginTx(TxKind::HelloResult, response, json_length)) {
            closeClient();
            return;
        }
        client_phase = ClientPhase::AwaitingMandatorySnapshot;
        phase_started_ms = now_monotonic_ms;
    }

    __attribute__((noinline)) bool beginApplicationHelloResult(
        const LanEnvelope &request_envelope,
        const HelloRequest &request,
        uint8_t selected_minor,
        const uint8_t transport_hash[32],
        LanReplayDisposition replay
    ) {
        LanOutboundEnvelope response = {};
        if (!makeAuthenticatedEnvelope(
                LanMessageType::HelloResult,
                &request_envelope.message_id, response)) {
            return false;
        }
        if (response.expires_at_ms < request_envelope.expires_at_ms) {
            response.expires_at_ms = request_envelope.expires_at_ms;
        }
        LanHelloResultNegotiation negotiation = {};
        negotiation.supported_protocol.range_form =
            request.supported_protocol.range_form;
        negotiation.supported_protocol.major =
            rangelink::protocol::kLanMajor;
        negotiation.supported_protocol.baseline_minor =
            rangelink::protocol::kLanBaselineMinor;
        negotiation.supported_protocol.maximum_minor =
            request.supported_protocol.range_form
                ? rangelink::protocol::kLanCurrentMinor
                : rangelink::protocol::kLanBaselineMinor;
        negotiation.has_selected_protocol =
            request.supported_protocol.range_form;
        negotiation.selected_minor = selected_minor;
        negotiation.receipt_epoch = request.supported_protocol.range_form
            ? receipt_journal.record().receipt_epoch : 0;
        size_t json_length = 0;
        const LanStatus serialized = serializeHelloResultNegotiated(
            response, request.challenge_nonce, state->board_revision,
            state->pairing.credential_generation, negotiation, tx_buffer,
            tx_capacity - 4U, json_length);
        CryptoProvider::secureZero(&negotiation, sizeof(negotiation));
        if (serialized != LanStatus::Ok) return false;
        if (replay == LanReplayDisposition::OutOfOrder) {
            // The caller has admitted only a fresh, fully authenticated
            // application hello. Retire stale transport-result descriptors
            // and let recordLanResult advance sequence -> sequence+1 in this
            // same PersistentState commit before any response byte is queued.
            memset(state->lan_results, 0, sizeof(state->lan_results));
            state->pairing.next_receive_sequence =
                request_envelope.sequence;
            replay = LanReplayDisposition::NewRequest;
        }
        if (replay == LanReplayDisposition::NewRequest) {
            if (!recordInboundResult(
                    request_envelope, transport_hash,
                    LanMessageType::HelloResult,
                    state->board_revision)) {
                return false;
            }
        } else if (replay != LanReplayDisposition::CachedDuplicate) {
            return false;
        }
        return beginTx(TxKind::HelloResult, response, json_length);
    }

    void processHello(
        const LanEnvelope &envelope,
        const uint8_t *body,
        size_t length
    ) {
        if (client_phase != ClientPhase::AwaitingAuthentication ||
            validateLanSecretFieldPlacement(envelope) != LanStatus::Ok) {
            closeClientAfterPeerFailure();
            return;
        }
        HelloRequest request = {};
        uint8_t payload_hash[32] = {};
        if (parseHelloRequest(envelope, request) != LanStatus::Ok ||
            authenticateHelloRequest(
                *state, envelope, request, body, length,
                tls_leaf_sha256, payload_hash) != LanStatus::Ok) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN Hello authentication rejected");
#endif
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(payload_hash, sizeof(payload_hash));
            closeClientAfterPeerFailure();
            return;
        }
        CryptoProvider::secureZero(payload_hash, sizeof(payload_hash));

        // The Hello proof has now authenticated the controller and exact
        // envelope through the current pairing authority. It is therefore a
        // valid time bootstrap source even when public SNTP is unavailable.
        // The clock owner persists its rollback anchor before returning true.
        if (trusted_clock != nullptr && envelope.sequence != 0) {
            const bool time_accepted =
                trusted_clock->acceptAuthenticatedControllerTime(
                    envelope.sent_at_ms, envelope.expires_at_ms,
                    state->pairing.credential_generation,
                    envelope.sequence, now_monotonic_ms);
            const uint64_t authenticated_now =
                trusted_clock->nowEpochMs();
            if (authenticated_now != 0) now_epoch_ms = authenticated_now;
            if (!time_accepted && now_epoch_ms == 0) {
                CryptoProvider::secureZero(&request, sizeof(request));
                closeClientAfterPeerFailure();
                return;
            }
        }

        if (tls_identity_rotation_record != nullptr &&
            tls_identity_rotation_store != nullptr &&
            tls_identity_rotation_record->phase ==
                TlsIdentityRotationPhase::ProbeNew) {
            if (!CryptoProvider::constantTimeEqual(
                    tls_leaf_sha256,
                    tls_identity_rotation_record->prepared.
                        certificate_sha256, 32) ||
                authenticateTlsIdentityRuntimeProbe(
                    *tls_identity_rotation_store,
                    *tls_identity_rotation_record,
                    tls_leaf_sha256, controller_rotation_workspace,
                    controller_rotation_workspace_capacity) !=
                    TlsIdentityRuntimeStatus::Advanced) {
                CryptoProvider::secureZero(&request, sizeof(request));
                closeClientAfterPeerFailure();
                return;
            }
        }

        if (receipt_store == nullptr || !receipt_journal.loaded() ||
            receipt_journal.quarantined()) {
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClient();
            return;
        }
        if (receipt_journal.record().maintenance_admission.occupied &&
            receipt_journal.record().maintenance_admission.stage ==
                LanMaintenanceAdmissionStage::AdmittedPending) {
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClientAfterPeerFailure();
            return;
        }
        if (request.has_upgrade_transition) {
            processUpgradeControl(envelope, request);
            CryptoProvider::secureZero(&request, sizeof(request));
            return;
        }

        LanMinorHelloInput hello_input = {};
        hello_input.envelope_minor = envelope.protocol_minor;
        hello_input.range_advertisement =
            request.supported_protocol.range_form;
        hello_input.baseline_minor =
            request.supported_protocol.baseline_minor;
        hello_input.maximum_minor =
            request.supported_protocol.maximum_minor;
        hello_input.has_receipt_reconciliation =
            request.has_receipt_reconciliation;
        hello_input.receipt_epoch = request.receipt_epoch;
        hello_input.acknowledged_receipt_generation =
            request.acknowledged_receipt_generation;
        LanMinorHelloPlan hello_plan = {};
        if (planLanMinorHello(
                receipt_journal.record(), hello_input, hello_plan) !=
            LanReceiptJournalStatus::Ok) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN Hello minor plan rejected");
#endif
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClientAfterPeerFailure();
            return;
        }
        const uint8_t selected_minor = hello_plan.selected_minor;
        if (validateLanFreshness(envelope, now_epoch_ms) != LanStatus::Ok) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN Hello freshness rejected");
#endif
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClientAfterPeerFailure();
            return;
        }
        uint8_t transport_hash[32] = {};
        if (!hashTransportEnvelope(body, length, transport_hash)) {
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClient();
            return;
        }
        CachedLanResult cached = {};
        LanReplayDisposition replay = inspectLanReplay(
            *state, envelope, transport_hash, cached);
        if (replay == LanReplayDisposition::OutOfOrder &&
            !canRecoverAuthenticatedLanHelloGap(*state, envelope)) {
            replay = LanReplayDisposition::Invalid;
        }
        if (replay != LanReplayDisposition::NewRequest &&
            replay != LanReplayDisposition::OutOfOrder &&
            (replay != LanReplayDisposition::CachedDuplicate ||
             cached.response_kind != static_cast<uint16_t>(
                 LanMessageType::HelloResult))) {
#if defined(RANGELINK_INTEGRATION)
            Serial.println("[RANGELINK][INTEGRATION] LAN Hello replay rejected");
#endif
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(transport_hash,
                                       sizeof(transport_hash));
            closeClientAfterPeerFailure();
            return;
        }

        CryptoProvider::secureZero(
            &pending_snapshot_receipts,
            sizeof(pending_snapshot_receipts));
        CryptoProvider::secureZero(reconciliation_intents,
                                   sizeof(reconciliation_intents));
        pending_snapshot_receipts_valid = false;
        if (envelope.protocol_minor ==
            rangelink::protocol::kLanCurrentMinor) {
            if (!request.has_receipt_reconciliation ||
                request.receipt_epoch !=
                    receipt_journal.record().receipt_epoch) {
                CryptoProvider::secureZero(&request, sizeof(request));
                closeClient();
                return;
            }
            if (
                receipt_journal.recoverApplying(
                    *receipt_store, *state) !=
                    LanReceiptJournalStatus::Ok) {
                CryptoProvider::secureZero(&request, sizeof(request));
                closeClient();
                return;
            }
            for (size_t index = 0;
                 index < request.reconcile_intent_count; ++index) {
                reconciliation_intents[index].operation_kind =
                    request.reconcile_intents[index].operation_type ==
                            LanReconcileOperationType::RegistrationDecision
                        ? LanReceiptOperationKind::RegistrationDecision
                        : LanReceiptOperationKind::ThresholdSet;
                reconciliation_intents[index].operation_id =
                    request.reconcile_intents[index].operation_id;
                memcpy(reconciliation_intents[index].operation_hash,
                       request.reconcile_intents[index].operation_hash,
                       sizeof(reconciliation_intents[index].operation_hash));
            }
#if defined(RANGELINK_INTEGRATION)
            if (request.reconcile_intent_count == 0) {
                Serial.println("[RANGELINK][INTEGRATION] LAN reconcile list empty");
            }
            for (const auto &entry : receipt_journal.record().entries) {
                if (entry.occupied && entry.stage == LanReceiptStage::Applying) {
                    Serial.println("[RANGELINK][INTEGRATION] LAN receipt APPLYING retained");
                }
            }
#endif
            if (!lanReceiptIntentsCoverRetainedEntries(
                    receipt_journal.record(),
                    request.acknowledged_receipt_generation,
                    reconciliation_intents,
                    request.reconcile_intent_count)) {
                // Recover an older firmware's interrupted physical claim
                // without replacing the new Bridge again. This is already a
                // fully authenticated Hello; fresh credentials and a NEW
                // local button window are both required. Ordinary reconnects
                // retain the complete receipt-coverage requirement.
                const bool repaired = request.reconcile_intent_count == 0 &&
                    pairing_claim->windowOpen(now_monotonic_ms) &&
                    receipt_journal.retireForPhysicalPairing(
                        *receipt_store, state->pairing, true) ==
                            LanReceiptJournalStatus::Ok;
                if (repaired) {
                    pairing_claim->closePhysicalWindow();
                } else {
#if defined(RANGELINK_INTEGRATION)
                    Serial.println("[RANGELINK][INTEGRATION] LAN receipt coverage rejected");
#endif
                    CryptoProvider::secureZero(reconciliation_intents,
                                               sizeof(reconciliation_intents));
                    CryptoProvider::secureZero(&request, sizeof(request));
                    CryptoProvider::secureZero(transport_hash,
                                               sizeof(transport_hash));
                    closeClient();
                    return;
                }
            }
            uint64_t receipt_generation = 0;
            const LanReceiptJournalStatus prepared =
                receipt_journal.prepareResolutions(
                    *receipt_store, request.receipt_epoch,
                    request.acknowledged_receipt_generation,
                    reconciliation_intents,
                    request.reconcile_intent_count,
                    pending_snapshot_receipts.receipts,
                    kProductionLanMaximumReconcileIntents,
                    receipt_generation);
            CryptoProvider::secureZero(reconciliation_intents,
                                       sizeof(reconciliation_intents));
            if (prepared != LanReceiptJournalStatus::Ok) {
                CryptoProvider::secureZero(
                    &pending_snapshot_receipts,
                    sizeof(pending_snapshot_receipts));
                CryptoProvider::secureZero(&request, sizeof(request));
                closeClient();
                return;
            }
            pending_snapshot_receipts.receipt_epoch =
                request.receipt_epoch;
            pending_snapshot_receipts.receipt_generation =
                receipt_generation;
            pending_snapshot_receipts.receipt_count =
                request.reconcile_intent_count;
            pending_snapshot_receipts_valid = true;
        }

        markActivePeerAuthenticated();
        active_session_nonce = envelope.session_nonce;
        active_protocol_minor = envelope.protocol_minor;
        close_after_hello_result = false;
        mark_baseline_after_snapshot =
            hello_plan.mark_baseline_compatibility_after_snapshot;

        if (!beginApplicationHelloResult(
                envelope, request, selected_minor, transport_hash, replay)) {
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(transport_hash,
                                       sizeof(transport_hash));
            closeClient();
            return;
        }
        CryptoProvider::secureZero(&request, sizeof(request));
        CryptoProvider::secureZero(transport_hash, sizeof(transport_hash));
        client_phase = ClientPhase::AwaitingMandatorySnapshot;
        phase_started_ms = now_monotonic_ms;
    }

    void processDecision(
        const LanEnvelope &envelope,
        const uint8_t transport_hash[32],
        const CachedLanResult &cached,
        LanReplayDisposition replay
    ) {
        LanRegistrationDecisionRequest request = {};
        uint8_t operation_hash[32] = {};
        LanStatus status = parseRegistrationDecisionRequest(envelope, request);
        if (status == LanStatus::Ok) {
            status = hashRegistrationDecisionPayloadCanonical(
                request, operation_hash);
        }
        LanControlOutcome outcome = {};
        const auto apply = [&]() {
            return envelope.protocol_minor ==
                    rangelink::protocol::kLanCurrentMinor
                ? applyLanRegistrationDecisionWithReceipt(
                    *state, *atomic_store, *blob_store, *application,
                    *this, receipt_journal, *receipt_store, request,
                    operation_hash, now_epoch_ms, outcome)
                : applyLanRegistrationDecision(
                    *state, *atomic_store, *blob_store, *application,
                    *this, request, operation_hash,
                    now_epoch_ms, outcome);
        };
        if (replay == LanReplayDisposition::CachedDuplicate) {
            if (cached.response_kind == static_cast<uint16_t>(
                    LanMessageType::Error)) {
                status = cached.result_generation <=
                    static_cast<uint64_t>(LanStatus::CryptoFailure)
                    ? static_cast<LanStatus>(cached.result_generation)
                    : LanStatus::InvalidState;
            } else if (status == LanStatus::Ok &&
                       cached.response_kind == static_cast<uint16_t>(
                           LanMessageType::RegistrationResult)) {
                status = apply();
            } else {
                status = LanStatus::Replay;
            }
        } else if (replay == LanReplayDisposition::NewRequest &&
                   status == LanStatus::Ok) {
            status = apply();
        }
        if (outcome.terminal_state_committed) {
            // The durable authorization is already terminal even if the
            // synchronous radio barrier timed out. Never retain its identity
            // or precise telemetry while returning that fail-closed error.
            discardTransientTelemetry();
        }
        if (envelope.protocol_minor ==
                rangelink::protocol::kLanCurrentMinor &&
            status == LanStatus::PersistenceFailure) {
            runtime_faulted = true;
            CryptoProvider::secureZero(operation_hash,
                                       sizeof(operation_hash));
            closeClient();
            return;
        }
        if (replay == LanReplayDisposition::NewRequest) {
            const LanMessageType response_type = status == LanStatus::Ok
                ? LanMessageType::RegistrationResult : LanMessageType::Error;
            const uint64_t generation = status == LanStatus::Ok
                ? outcome.status_generation : static_cast<uint64_t>(status);
            if (generation == 0 || !recordInboundResult(
                    envelope, transport_hash, response_type, generation)) {
                CryptoProvider::secureZero(operation_hash,
                                           sizeof(operation_hash));
                closeClient();
                return;
            }
        }
        if (status != LanStatus::Ok) {
            if (!buildError(envelope, status)) closeClient();
            CryptoProvider::secureZero(operation_hash,
                                       sizeof(operation_hash));
            return;
        }
        // RLT3 peers durably confirm the matching result + snapshot before
        // acknowledging this report generation. A cut here retains an Applied
        // receipt, resolved by the existing fresh-Hello recovery protocol.
        if (result_confirmation_enabled && request.action == LanRegistrationAction::Delete &&
            envelope.protocol_minor == rangelink::protocol::kLanCurrentMinor) {
            LanReceiptIntent intent = {};
            intent.operation_kind = LanReceiptOperationKind::RegistrationDecision;
            intent.operation_id = request.decision_id;
            memcpy(intent.operation_hash, operation_hash, sizeof(intent.operation_hash));
            LanReceiptResolution resolution = {};
            uint64_t reported = 0;
            const auto prepared = receipt_journal.prepareResolutions(*receipt_store,
                receipt_journal.record().receipt_epoch, 0, &intent, 1, &resolution, 1, reported);
            CryptoProvider::secureZero(&intent, sizeof(intent));
            const bool applied = prepared == LanReceiptJournalStatus::Ok &&
                resolution.disposition == LanReceiptDisposition::Applied;
            CryptoProvider::secureZero(&resolution, sizeof(resolution));
            if (!applied) {
                CryptoProvider::secureZero(operation_hash, sizeof(operation_hash));
                closeClient();
                return;
            }
        }
        LanOutboundEnvelope response = {};
        if (!makeAuthenticatedEnvelope(
                LanMessageType::RegistrationResult,
                &envelope.message_id, response)) {
            CryptoProvider::secureZero(operation_hash,
                                       sizeof(operation_hash));
            closeClient();
            return;
        }
        size_t json_length = 0;
        const LanStatus serialized = serializeRegistrationResult(
            response, request, outcome, tx_buffer,
            tx_capacity - 4U, json_length);
        CryptoProvider::secureZero(operation_hash, sizeof(operation_hash));
        if (serialized != LanStatus::Ok ||
            !beginTx(TxKind::RegistrationResult, response, json_length)) {
            closeClient();
        }
    }

    void processThreshold(
        const LanEnvelope &envelope,
        const uint8_t transport_hash[32],
        const CachedLanResult &cached,
        LanReplayDisposition replay
    ) {
        LanThresholdSetRequest request = {};
        uint8_t operation_hash[32] = {};
        LanStatus status = parseThresholdSetRequest(envelope, request);
        if (status == LanStatus::Ok) {
            status = hashThresholdSetPayloadCanonical(request, operation_hash);
        }
        LanControlOutcome outcome = {};
        const auto apply = [&]() {
            return envelope.protocol_minor ==
                    rangelink::protocol::kLanCurrentMinor
                ? applyLanThresholdSetWithReceipt(
                    *state, *atomic_store, *blob_store, *application,
                    receipt_journal, *receipt_store, request,
                    operation_hash, now_epoch_ms, outcome)
                : applyLanThresholdSet(
                    *state, *atomic_store, *blob_store, *application,
                    request, operation_hash, now_epoch_ms, outcome);
        };
        if (replay == LanReplayDisposition::CachedDuplicate) {
            if (cached.response_kind == static_cast<uint16_t>(
                    LanMessageType::Error)) {
                status = cached.result_generation <=
                    static_cast<uint64_t>(LanStatus::CryptoFailure)
                    ? static_cast<LanStatus>(cached.result_generation)
                    : LanStatus::InvalidState;
            } else if (status == LanStatus::Ok &&
                       cached.response_kind == static_cast<uint16_t>(
                           LanMessageType::ThresholdResult)) {
                status = apply();
            } else {
                status = LanStatus::Replay;
            }
        } else if (replay == LanReplayDisposition::NewRequest &&
                   status == LanStatus::Ok) {
            status = apply();
        }
        if (envelope.protocol_minor ==
                rangelink::protocol::kLanCurrentMinor &&
            status == LanStatus::PersistenceFailure) {
            runtime_faulted = true;
            CryptoProvider::secureZero(operation_hash,
                                       sizeof(operation_hash));
            closeClient();
            return;
        }
        if (replay == LanReplayDisposition::NewRequest) {
            const LanMessageType response_type = status == LanStatus::Ok
                ? LanMessageType::ThresholdResult : LanMessageType::Error;
            const uint64_t generation = status == LanStatus::Ok
                ? outcome.status_generation : static_cast<uint64_t>(status);
            if (generation == 0 || !recordInboundResult(
                    envelope, transport_hash, response_type, generation)) {
                CryptoProvider::secureZero(operation_hash,
                                           sizeof(operation_hash));
                closeClient();
                return;
            }
        }
        if (status != LanStatus::Ok) {
            if (!buildError(envelope, status)) closeClient();
            CryptoProvider::secureZero(operation_hash,
                                       sizeof(operation_hash));
            return;
        }
        LanOutboundEnvelope response = {};
        if (!makeAuthenticatedEnvelope(
                LanMessageType::ThresholdResult,
                &envelope.message_id, response)) {
            CryptoProvider::secureZero(operation_hash,
                                       sizeof(operation_hash));
            closeClient();
            return;
        }
        size_t json_length = 0;
        const LanStatus serialized = serializeThresholdResult(
            response, request, outcome, tx_buffer,
            tx_capacity - 4U, json_length);
        CryptoProvider::secureZero(operation_hash, sizeof(operation_hash));
        if (serialized != LanStatus::Ok ||
            !beginTx(TxKind::ThresholdResult, response, json_length)) {
            closeClient();
        }
    }

    void processMaintenanceOpen(
        const LanEnvelope &envelope,
        const uint8_t *body,
        size_t length,
        bool direct_first_record
    ) {
        const bool phase_allowed = direct_first_record
            ? client_phase == ClientPhase::AwaitingAuthentication
            : client_phase == ClientPhase::Authenticated &&
                active_protocol_minor ==
                    rangelink::protocol::kLanBaselineMinor &&
                receipt_journal.record().minor_state ==
                    LanMinorTransitionState::ActiveBaseline;
        LanMigrationOpenRequest request = {};
        Role1MigrationAuthenticatedSessionBinding binding = {};
        uint8_t request_hash[32] = {};
        uint8_t transport_hash[32] = {};
        uint8_t artifact_hash[32] = {};
        uint8_t downstream_anchor_hash[32] = {};
        CryptoProvider::secureZero(
            &maintenance_admission_work,
            sizeof(maintenance_admission_work));
        const bool accepted_auth = phase_allowed &&
            maintenancePlaneAvailable() &&
            migration_transport != nullptr &&
            state->storage_generation != 0 &&
            state->storage_generation < UINT64_MAX - 1U &&
            envelope.sequence < UINT64_MAX - 1U &&
            validateLanSecretFieldPlacement(envelope) == LanStatus::Ok &&
            validateLanFreshness(envelope, now_epoch_ms) == LanStatus::Ok &&
            parseMigrationOpenRequest(envelope, request) == LanStatus::Ok &&
            authenticateMigrationOpenRequest(
                *state, envelope, request, body, length,
                tls_leaf_sha256, binding,
                request_hash) == LanStatus::Ok;
        if (!accepted_auth) {
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(&binding, sizeof(binding));
            CryptoProvider::secureZero(request_hash, sizeof(request_hash));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            CryptoProvider::secureZero(
                artifact_hash, sizeof(artifact_hash));
            CryptoProvider::secureZero(
                &maintenance_admission_work,
                sizeof(maintenance_admission_work));
            closeClientAfterPeerFailure();
            return;
        }
        if (direct_first_record) {
            // Exact-wire controller proof authentication is complete, but no
            // durable maintenance
            // cursor has been consumed.  Bind only this volatile session so
            // the read-only manifest/root preflight can prove the same TLS
            // authority; any rejection below closes and scrubs it.
            maintenance_session_nonce = envelope.session_nonce;
            client_phase = ClientPhase::MaintenanceAuthenticated;
            markActivePeerAuthenticated();
        }
        if (direct_first_record) {
            const ByteSpan artifact = {
                request.signed_manifest,
                sizeof(request.signed_manifest)};
            if (CryptoProvider::sha256(
                    &artifact, 1, artifact_hash) != CryptoStatus::Ok ||
                !migration_transport->initialOpenJournalAbsent() ||
                !migration_transport->preflightNormalAuthenticatedOpen(
                    body, length, binding, now_monotonic_ms,
                    now_epoch_ms,
                    Role1MaintenanceIngressPlane::
                        DirectMaintenanceSession) ||
                !hashTransportEnvelope(body, length, transport_hash) ||
                !admitDirectMaintenanceRequest(
                    envelope, request.campaign_operation_id,
                    request.attempt_operation_id, transport_hash,
                    artifact_hash,
                    LanMaintenanceOperationKind::MigrationOpen,
                    false, downstream_anchor_hash,
                    maintenance_admission_work)) {
                CryptoProvider::secureZero(&request, sizeof(request));
                CryptoProvider::secureZero(&binding, sizeof(binding));
                CryptoProvider::secureZero(
                    request_hash, sizeof(request_hash));
                CryptoProvider::secureZero(
                    transport_hash, sizeof(transport_hash));
                CryptoProvider::secureZero(
                    artifact_hash, sizeof(artifact_hash));
                CryptoProvider::secureZero(
                    &maintenance_admission_work,
                    sizeof(maintenance_admission_work));
                closeClientAfterPeerFailure();
                return;
            }
        }
        const Role1MigrationLanTransportStatus accepted =
            migration_transport->acceptNormalAuthenticatedOpen(
                body, length, binding, !direct_first_record,
                now_monotonic_ms, now_epoch_ms,
                direct_first_record
                    ? Role1MaintenanceIngressPlane::
                          DirectMaintenanceSession
                    : Role1MaintenanceIngressPlane::
                          LegacyApplicationSession);
        const bool admission_closed = !direct_first_record ||
            (accepted == Role1MigrationLanTransportStatus::NeedExactOutput
                ? completePendingMaintenanceAdmission(
                      maintenance_admission_work)
                : recoverPendingMaintenanceAdmission());
        CryptoProvider::secureZero(&request, sizeof(request));
        CryptoProvider::secureZero(&binding, sizeof(binding));
        CryptoProvider::secureZero(request_hash, sizeof(request_hash));
        CryptoProvider::secureZero(transport_hash, sizeof(transport_hash));
        CryptoProvider::secureZero(artifact_hash, sizeof(artifact_hash));
        CryptoProvider::secureZero(
            &maintenance_admission_work,
            sizeof(maintenance_admission_work));
        if (accepted != Role1MigrationLanTransportStatus::NeedExactOutput ||
            !admission_closed) {
            if (!admission_closed) {
                runtime_faulted = true;
                migration_transport->
                    reportMaintenanceAdmissionFinalizationFailure();
            }
            if (migration_transport->frozenShutdownRequired()) {
                completeFrozenMigrationShutdown();
            } else {
                closeClient();
            }
            return;
        }
        discardTransientTelemetry();
        clearTx();
        tx_next_sequence = 0;
        tx_reserved_end = 0;
        client_phase = ClientPhase::Migration;
        migration_tls_io.bind(tls);
        markActivePeerAuthenticated();
    }

    void processMaintenanceCutover(
        const LanEnvelope &envelope,
        const uint8_t *body,
        size_t length,
        bool direct_first_record
    ) {
        const bool phase_allowed = direct_first_record
            ? client_phase == ClientPhase::AwaitingAuthentication
            : client_phase == ClientPhase::Authenticated &&
                active_protocol_minor ==
                    rangelink::protocol::kLanBaselineMinor &&
                receipt_journal.record().minor_state ==
                    LanMinorTransitionState::ActiveBaseline;
        LanMigrationCutoverRequest request = {};
        Role1MigrationAuthenticatedSessionBinding binding = {};
        uint8_t request_hash[32] = {};
        uint8_t transport_hash[32] = {};
        uint8_t artifact_hash[32] = {};
        uint8_t downstream_anchor_hash[32] = {};
        bool downstream_anchor_present = false;
        CryptoProvider::secureZero(
            &maintenance_admission_work,
            sizeof(maintenance_admission_work));
        const bool accepted_auth = phase_allowed &&
            maintenancePlaneAvailable() && cutover_ingress != nullptr &&
            !cutover_boundary_latched &&
            cutover_ingress->readyForAuthenticatedCutover() &&
            state->storage_generation != 0 &&
            validateLanSecretFieldPlacement(envelope) == LanStatus::Ok &&
            validateLanFreshness(envelope, now_epoch_ms) == LanStatus::Ok &&
            parseMigrationCutoverRequest(envelope, request) ==
                LanStatus::Ok &&
            authenticateMigrationCutoverRequest(
                *state, envelope, request, body, length,
                tls_leaf_sha256, binding,
                request_hash) == LanStatus::Ok;
        if (!accepted_auth) {
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(&binding, sizeof(binding));
            CryptoProvider::secureZero(request_hash, sizeof(request_hash));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            CryptoProvider::secureZero(
                artifact_hash, sizeof(artifact_hash));
            CryptoProvider::secureZero(
                downstream_anchor_hash,
                sizeof(downstream_anchor_hash));
            CryptoProvider::secureZero(
                &maintenance_admission_work,
                sizeof(maintenance_admission_work));
            closeClientAfterPeerFailure();
            return;
        }
        if (direct_first_record) {
            maintenance_session_nonce = envelope.session_nonce;
            client_phase = ClientPhase::MaintenanceAuthenticated;
            markActivePeerAuthenticated();
        }
        // Entropy/timestamp acquisition precedes the irreversible cutover
        // latch. The dedicated cutover request journal then binds the exact
        // request before these bytes may be exposed.
        LanOutboundEnvelope response = {};
        if (!makeMaintenanceEnvelope(
                envelope, LanMessageType::MigrationCutoverResult,
                response)) {
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(&binding, sizeof(binding));
            CryptoProvider::secureZero(request_hash, sizeof(request_hash));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            CryptoProvider::secureZero(
                artifact_hash, sizeof(artifact_hash));
            CryptoProvider::secureZero(
                downstream_anchor_hash,
                sizeof(downstream_anchor_hash));
            CryptoProvider::secureZero(
                &maintenance_admission_work,
                sizeof(maintenance_admission_work));
            closeClient();
            return;
        }
        if (direct_first_record) {
            const ByteSpan artifact = {
                request.signed_operational_manifest,
                sizeof(request.signed_operational_manifest)};
            if (CryptoProvider::sha256(
                    &artifact, 1, artifact_hash) != CryptoStatus::Ok ||
                cutover_ingress->preflightAuthenticatedCutover(
                    envelope, body, length, binding,
                    Role1MaintenanceIngressPlane::
                        DirectMaintenanceSession) !=
                    Role1CutoverParkingIngressStatus::Staged ||
                !cutover_ingress->maintenanceAdmissionDownstreamAnchor(
                    downstream_anchor_present,
                    downstream_anchor_hash) ||
                !hashTransportEnvelope(body, length, transport_hash) ||
                !admitDirectMaintenanceRequest(
                    envelope, request.campaign_operation_id,
                    request.attempt_operation_id, transport_hash,
                    artifact_hash,
                    LanMaintenanceOperationKind::MigrationCutover,
                    downstream_anchor_present,
                    downstream_anchor_hash,
                    maintenance_admission_work)) {
                CryptoProvider::secureZero(&request, sizeof(request));
                CryptoProvider::secureZero(&binding, sizeof(binding));
                CryptoProvider::secureZero(
                    request_hash, sizeof(request_hash));
                CryptoProvider::secureZero(
                    transport_hash, sizeof(transport_hash));
                CryptoProvider::secureZero(
                    artifact_hash, sizeof(artifact_hash));
                CryptoProvider::secureZero(
                    downstream_anchor_hash,
                    sizeof(downstream_anchor_hash));
                CryptoProvider::secureZero(
                    &maintenance_admission_work,
                    sizeof(maintenance_admission_work));
                closeClientAfterPeerFailure();
                return;
            }
        }
        const Role1CutoverParkingIngressStatus accepted =
            cutover_ingress->acceptAuthenticatedCutover(
                envelope, body, length, binding,
                direct_first_record
                    ? Role1MaintenanceIngressPlane::
                          DirectMaintenanceSession
                    : Role1MaintenanceIngressPlane::
                          LegacyApplicationSession);
        const bool staged = accepted ==
            Role1CutoverParkingIngressStatus::Staged;
        const bool already = accepted ==
            Role1CutoverParkingIngressStatus::AlreadyStaged;
        const bool admission_closed = !direct_first_record ||
            ((staged || already)
                ? completePendingMaintenanceAdmission(
                      maintenance_admission_work)
                : recoverPendingMaintenanceAdmission());
        CryptoProvider::secureZero(&binding, sizeof(binding));
        CryptoProvider::secureZero(request_hash, sizeof(request_hash));
        CryptoProvider::secureZero(transport_hash, sizeof(transport_hash));
        CryptoProvider::secureZero(artifact_hash, sizeof(artifact_hash));
        CryptoProvider::secureZero(
            downstream_anchor_hash, sizeof(downstream_anchor_hash));
        CryptoProvider::secureZero(
            &maintenance_admission_work,
            sizeof(maintenance_admission_work));
        if ((!staged && !already) || !admission_closed ||
            !cutover_boundary_latched ||
            !migration_v4_boundary_latched ||
            !migration_normal_lan_frozen ||
            !core::fixedBytesEqual(
                cutover_campaign_operation_id,
                request.campaign_operation_id)) {
            if (!admission_closed) runtime_faulted = true;
            CryptoProvider::secureZero(&request, sizeof(request));
            closeClient();
            return;
        }
        size_t json_length = 0;
        const LanStatus serialized = serializeMigrationCutoverResult(
            response, request.campaign_operation_id, already,
            tx_buffer, tx_capacity - 4U, json_length);
        CryptoProvider::secureZero(&request, sizeof(request));
        if (serialized != LanStatus::Ok ||
            !beginTx(
                TxKind::MigrationCutoverResult,
                response, json_length)) {
            closeClient();
        }
    }

    bool commitControllerRotationRecord(
        const ControllerRotationRecord &expected,
        const ControllerRotationRecord &candidate
    ) {
        if (controller_rotation_store == nullptr ||
            controller_rotation_record == nullptr ||
            controller_rotation_workspace == nullptr ||
            commitControllerRotationSuccessor(
                *controller_rotation_store, expected, candidate,
                controller_rotation_workspace,
                controller_rotation_workspace_capacity) !=
                ControllerRotationRecoveryStatus::Verified) {
            return false;
        }
        ControllerRotationRecovery recovered = recoverControllerRotation(
            *controller_rotation_store, controller_rotation_workspace,
            controller_rotation_workspace_capacity);
        if (recovered.status ==
                ControllerRotationRecoveryStatus::RepairRequired) {
            if (repairControllerRotationMirror(
                    *controller_rotation_store, recovered,
                    controller_rotation_workspace,
                    controller_rotation_workspace_capacity) !=
                    ControllerRotationRecoveryStatus::Verified) {
                CryptoProvider::secureZero(
                    &recovered, sizeof(recovered));
                return false;
            }
            recovered = recoverControllerRotation(
                *controller_rotation_store,
                controller_rotation_workspace,
                controller_rotation_workspace_capacity);
        }
        const bool exact =
            recovered.status == ControllerRotationRecoveryStatus::Verified &&
            controllerRotationRecordsEqual(recovered.record, candidate);
        if (exact) *controller_rotation_record = recovered.record;
        CryptoProvider::secureZero(&recovered, sizeof(recovered));
        return exact;
    }

    bool commitOwnerRecoveryRecord(
        const OwnerRecoveryRecord &expected,
        const OwnerRecoveryRecord &candidate
    ) {
        if (owner_recovery_store == nullptr ||
            owner_recovery_record == nullptr ||
            controller_rotation_workspace == nullptr ||
            commitOwnerRecoverySuccessor(
                *owner_recovery_store, expected, candidate,
                controller_rotation_workspace,
                controller_rotation_workspace_capacity) !=
                OwnerRecoveryJournalStatus::Verified) {
            return false;
        }
        OwnerRecoveryJournalResult recovered = recoverOwnerRecoveryJournal(
            *owner_recovery_store, controller_rotation_workspace,
            controller_rotation_workspace_capacity);
        if (recovered.status == OwnerRecoveryJournalStatus::RepairRequired) {
            if (repairOwnerRecoveryMirror(
                    *owner_recovery_store, recovered,
                    controller_rotation_workspace,
                    controller_rotation_workspace_capacity) !=
                    OwnerRecoveryJournalStatus::Verified) {
                CryptoProvider::secureZero(&recovered, sizeof(recovered));
                return false;
            }
            recovered = recoverOwnerRecoveryJournal(
                *owner_recovery_store, controller_rotation_workspace,
                controller_rotation_workspace_capacity);
        }
        const bool exact_record =
            recovered.status == OwnerRecoveryJournalStatus::Verified &&
            ownerRecoveryRecordsEqual(recovered.record, candidate);
        if (exact_record) *owner_recovery_record = recovered.record;
        CryptoProvider::secureZero(&recovered, sizeof(recovered));
        return exact_record;
    }

    bool openPhysicalOwnerRecoveryWindow(
        uint64_t monotonic_ms,
        uint64_t duration_ms
    ) {
        CryptoProvider::secureZero(
            &owner_recovery_next_work,
            sizeof(owner_recovery_next_work));
        if (!server_running || runtime_faulted || state == nullptr ||
            owner_recovery_store == nullptr ||
            owner_recovery_record == nullptr ||
            controller_rotation_record == nullptr ||
            owner_recovery_window_active ||
            owner_recovery_restart_requested ||
            duration_ms != rangelink::protocol::kLanOwnerRecoveryWindowMs ||
            monotonic_ms > UINT64_MAX - duration_ms ||
            !state->pairing.pairing_provisioned ||
            state->pairing.epoch !=
                controller_rotation_record->controller_epoch ||
            (controller_rotation_record->phase !=
                 ControllerRotationPhase::Stable &&
             controller_rotation_record->phase !=
                 ControllerRotationPhase::Finalized)) {
            return false;
        }
        uint8_t challenge[16] = {};
        const bool generated = CryptoProvider::randomBytes(
                challenge, sizeof(challenge)) == CryptoStatus::Ok &&
            bytesNonzero(challenge, sizeof(challenge));
        if (!generated ||
            rangelink::production::openOwnerRecoveryWindow(
                *owner_recovery_record, challenge, state->board_epoch,
                state->pairing.epoch, owner_recovery_next_work) !=
                OwnerRecoveryStatus::Advanced) {
            CryptoProvider::secureZero(challenge, sizeof(challenge));
            CryptoProvider::secureZero(
                &owner_recovery_next_work,
                sizeof(owner_recovery_next_work));
            return false;
        }
        CryptoProvider::secureZero(challenge, sizeof(challenge));
        closeClient();
        discardTransientTelemetry();
        if (!commitOwnerRecoveryRecord(
                *owner_recovery_record, owner_recovery_next_work)) {
            CryptoProvider::secureZero(
                &owner_recovery_next_work,
                sizeof(owner_recovery_next_work));
            return false;
        }
        owner_recovery_window_deadline_ms = monotonic_ms + duration_ms;
        owner_recovery_window_active = true;
        CryptoProvider::secureZero(
            &owner_recovery_next_work,
            sizeof(owner_recovery_next_work));
        return true;
    }

    bool closeExpiredOwnerRecoveryWindow() {
        if (!owner_recovery_window_active) return true;
        if (owner_recovery_record == nullptr ||
            owner_recovery_record->phase != OwnerRecoveryPhase::WindowOpen) {
            owner_recovery_window_active = false;
            owner_recovery_window_deadline_ms = 0;
            return false;
        }
        CryptoProvider::secureZero(
            &owner_recovery_next_work,
            sizeof(owner_recovery_next_work));
        const bool closed = closeInterruptedOwnerRecoveryWindow(
                *owner_recovery_record, owner_recovery_next_work) ==
                OwnerRecoveryStatus::Advanced &&
            commitOwnerRecoveryRecord(
                *owner_recovery_record, owner_recovery_next_work);
        CryptoProvider::secureZero(
            &owner_recovery_next_work,
            sizeof(owner_recovery_next_work));
        owner_recovery_window_active = false;
        owner_recovery_window_deadline_ms = 0;
        closeClient();
        return closed;
    }

    void processOwnerRecoveryChallenge(const LanEnvelope &envelope) {
        if (!owner_recovery_window_active ||
            owner_recovery_window_deadline_ms == 0 ||
            now_monotonic_ms >= owner_recovery_window_deadline_ms ||
            state == nullptr || owner_recovery_record == nullptr ||
            controller_rotation_record == nullptr ||
            owner_recovery_record->phase != OwnerRecoveryPhase::WindowOpen ||
            !core::fixedBytesEqual(envelope.board_id,
                                   state->provisioning.board_id) ||
            validateLanSecretFieldPlacement(envelope) != LanStatus::Ok ||
            validateLanFreshness(envelope, now_epoch_ms) != LanStatus::Ok) {
            closeClientAfterPeerFailure();
            return;
        }
        LanOwnerRecoveryChallengeRequest request = {};
        if (parseOwnerRecoveryChallengeRequest(envelope, request) !=
                LanStatus::Ok) {
            closeClientAfterPeerFailure();
            return;
        }
        LanOutboundEnvelope response = {};
        size_t json_length = 0;
        if (!makeOwnerRecoveryEnvelope(
                envelope, LanMessageType::OwnerRecoveryChallengeResult,
                response) ||
            serializeOwnerRecoveryChallengeResult(
                response, request.challenge_request_nonce,
                *owner_recovery_record,
                controller_rotation_record->active,
                tx_buffer, tx_capacity - 4U, json_length) != LanStatus::Ok ||
            !beginTx(
                TxKind::OwnerRecoveryChallengeResult,
                response, json_length)) {
            closeClient();
        }
    }

    void processOwnerRecoveryAuthorize(const LanEnvelope &envelope) {
        CryptoProvider::secureZero(
            &owner_recovery_next_work,
            sizeof(owner_recovery_next_work));
        if (!owner_recovery_window_active ||
            owner_recovery_window_deadline_ms == 0 ||
            now_monotonic_ms >= owner_recovery_window_deadline_ms ||
            state == nullptr || owner_recovery_record == nullptr ||
            controller_rotation_record == nullptr ||
            owner_recovery_record->phase != OwnerRecoveryPhase::WindowOpen ||
            !core::fixedBytesEqual(envelope.board_id,
                                   state->provisioning.board_id) ||
            validateLanSecretFieldPlacement(envelope) != LanStatus::Ok ||
            validateLanFreshness(envelope, now_epoch_ms) != LanStatus::Ok) {
            closeClientAfterPeerFailure();
            return;
        }
        LanOwnerRecoveryAuthorizeRequest parsed = {};
        if (parseOwnerRecoveryAuthorizeRequest(envelope, parsed) !=
                LanStatus::Ok ||
            state->pairing.credential_generation == UINT64_MAX ||
            parsed.request.candidate.generation !=
                state->pairing.credential_generation + 1U ||
            parsed.request.candidate.key_id <= state->pairing.key_id ||
            controller_rotation_record->active.generation !=
                state->pairing.credential_generation ||
            controller_rotation_record->active.key_id !=
                state->pairing.key_id) {
            CryptoProvider::secureZero(&parsed, sizeof(parsed));
            closeClientAfterPeerFailure();
            return;
        }
        const OwnerRecoveryStatus authorized = authorizeOwnerRecovery(
            *owner_recovery_record, parsed.request,
            owner_recovery_next_work);
        const bool durable_status =
            authorized == OwnerRecoveryStatus::Advanced ||
            authorized == OwnerRecoveryStatus::AuthenticationFailureRecorded;
        if (!durable_status || !commitOwnerRecoveryRecord(
                *owner_recovery_record, owner_recovery_next_work)) {
            CryptoProvider::secureZero(&parsed, sizeof(parsed));
            CryptoProvider::secureZero(
                &owner_recovery_next_work,
                sizeof(owner_recovery_next_work));
            if (durable_status) runtime_faulted = true;
            closeClientAfterPeerFailure();
            return;
        }
        if (authorized ==
                OwnerRecoveryStatus::AuthenticationFailureRecorded) {
            if (owner_recovery_record->phase == OwnerRecoveryPhase::Locked) {
                owner_recovery_window_active = false;
                owner_recovery_window_deadline_ms = 0;
            }
            CryptoProvider::secureZero(&parsed, sizeof(parsed));
            CryptoProvider::secureZero(
                &owner_recovery_next_work,
                sizeof(owner_recovery_next_work));
            closeClientAfterPeerFailure();
            return;
        }
        owner_recovery_window_active = false;
        owner_recovery_window_deadline_ms = 0;
        markActivePeerAuthenticated();
        LanOutboundEnvelope response = {};
        size_t json_length = 0;
        const bool response_ready = makeOwnerRecoveryEnvelope(
                envelope, LanMessageType::OwnerRecoveryAuthorizeResult,
                response) &&
            serializeOwnerRecoveryAuthorizeResult(
                response, *owner_recovery_record,
                tx_buffer, tx_capacity - 4U, json_length) == LanStatus::Ok;
        CryptoProvider::secureZero(&parsed, sizeof(parsed));
        CryptoProvider::secureZero(
            &owner_recovery_next_work,
            sizeof(owner_recovery_next_work));
        if (!response_ready || !beginTx(
                TxKind::OwnerRecoveryAuthorizeResult,
                response, json_length)) {
            owner_recovery_restart_requested = true;
            closeClient();
        }
    }

    bool rotationTransactionMatches(
        const LanControllerRotationRequest &request,
        const ControllerRotationRecord &record
    ) const {
        return CryptoProvider::constantTimeEqual(
                   request.rotation_id.bytes, record.rotation_id,
                   sizeof(record.rotation_id)) &&
            CryptoProvider::constantTimeEqual(
                request.rotation_hash, record.rotation_hash,
                sizeof(record.rotation_hash));
    }

    void processControllerRotation(
        const LanEnvelope &envelope,
        const uint8_t *body,
        size_t length
    ) {
        CryptoProvider::secureZero(
            &auxiliary.controller_rotation_next_work,
            sizeof(auxiliary.controller_rotation_next_work));
        if (controller_rotation_store == nullptr ||
            controller_rotation_record == nullptr ||
            controller_rotation_workspace == nullptr ||
            !controllerRotationRecordValid(*controller_rotation_record)) {
            closeClient();
            return;
        }
        LanControllerRotationRequest request = {};
        uint8_t transport_hash[32] = {};
        if (parseControllerRotationRequest(envelope, request) !=
                LanStatus::Ok ||
            !hashTransportEnvelope(body, length, transport_hash)) {
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            closeClient();
            return;
        }

        ControllerRotationRecord current = *controller_rotation_record;
        const bool prepare =
            envelope.type == LanMessageType::ControllerRotatePrepare;
        const bool prove =
            envelope.type == LanMessageType::ControllerRotateProve;
        const bool commit = !prepare && !prove;
        if (commit &&
            (trusted_clock == nullptr ||
             !trusted_clock->credentialActivationAllowed())) {
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            closeClient();
            return;
        }
        const ControllerCredentialAuthority *proof_authority = nullptr;
        if (prepare) {
            proof_authority = &current.active;
        } else if ((prove &&
                    (current.phase == ControllerRotationPhase::Prepared ||
                     current.phase == ControllerRotationPhase::NewProven)) ||
                   (!prove &&
                    current.phase == ControllerRotationPhase::NewProven)) {
            proof_authority = &current.prepared;
        }
        ControllerChallengeBinding binding = {};
        if (proof_authority == nullptr ||
            authenticateControllerRotationRequest(
                *state, envelope, request, *proof_authority,
                body, length, tls_leaf_sha256, binding) != LanStatus::Ok) {
            CryptoProvider::secureZero(&binding, sizeof(binding));
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            closeClientAfterPeerFailure();
            return;
        }

        CachedLanResult cached = {};
        const LanReplayDisposition replay = inspectLanReplay(
            *state, envelope, transport_hash, cached);
        LanMessageType result_type =
            LanMessageType::ControllerRotateCommitResult;
        if (prepare) {
            result_type = LanMessageType::ControllerRotatePrepareResult;
        } else if (prove) {
            result_type = LanMessageType::ControllerRotateProveResult;
        }
        if (replay != LanReplayDisposition::NewRequest &&
            (replay != LanReplayDisposition::CachedDuplicate ||
             cached.response_kind !=
                 static_cast<uint16_t>(result_type))) {
            CryptoProvider::secureZero(&binding, sizeof(binding));
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            closeClient();
            return;
        }

        ControllerRotationRecord &next = auxiliary.controller_rotation_next_work;
        ControllerRotationStatus rotated = ControllerRotationStatus::InvalidState;
        if (prepare) {
            ControllerRotationRequest rotation = {};
            const bool terminal_retry =
                current.phase == ControllerRotationPhase::Finalized &&
                CryptoProvider::constantTimeEqual(
                    request.rotation_id.bytes,
                    current.terminal_rotation_id,
                    sizeof(current.terminal_rotation_id)) &&
                CryptoProvider::constantTimeEqual(
                    request.rotation_hash,
                    current.terminal_rotation_hash, 32) &&
                memcmp(request.candidate_credential_id.bytes,
                       current.active.credential_id, 16) == 0 &&
                request.candidate_key_id == current.active.key_id &&
                request.candidate_generation ==
                    current.active.generation;
            if (terminal_retry) {
                memcpy(rotation.rotation_id, request.rotation_id.bytes, 16);
                memcpy(rotation.rotation_hash, request.rotation_hash, 32);
                rotation.candidate = current.active;
            } else if (buildControllerRotationRequest(
                           current, request.rotation_id.bytes,
                           request.candidate_credential_id.bytes,
                           request.candidate_key_id,
                           request.candidate_generation, rotation) !=
                           ControllerRotationStatus::Advanced ||
                       !CryptoProvider::constantTimeEqual(
                           rotation.rotation_hash,
                           request.rotation_hash, 32)) {
                CryptoProvider::secureZero(&rotation, sizeof(rotation));
                rotated = ControllerRotationStatus::TransactionConflict;
            }
            if (rotated != ControllerRotationStatus::TransactionConflict) {
                rotated = prepareControllerRotation(
                    current, binding, request.controller_proof,
                    rotation, next);
            }
            CryptoProvider::secureZero(&rotation, sizeof(rotation));
        } else if (!rotationTransactionMatches(request, current)) {
            rotated = ControllerRotationStatus::TransactionConflict;
        } else if (prove) {
            rotated = provePreparedController(
                current, binding, request.controller_proof, next);
        } else {
            rotated = commitControllerRotation(current, next);
        }
        CryptoProvider::secureZero(&binding, sizeof(binding));
        if (rotated != ControllerRotationStatus::Advanced &&
            rotated != ControllerRotationStatus::Idempotent) {
            CryptoProvider::secureZero(&next, sizeof(next));
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            closeClient();
            return;
        }
        if (rotated == ControllerRotationStatus::Advanced &&
            !commitControllerRotationRecord(current, next)) {
            runtime_faulted = true;
            if (next.phase == ControllerRotationPhase::Committed) {
                controller_rotation_restart_requested = true;
            }
            CryptoProvider::secureZero(&next, sizeof(next));
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            closeClient();
            return;
        }
        const ControllerRotationRecord &durable =
            *controller_rotation_record;
        if (replay == LanReplayDisposition::NewRequest &&
            !recordInboundResult(
                envelope, transport_hash, result_type,
                durable.record_generation)) {
            if (durable.phase == ControllerRotationPhase::Committed) {
                controller_rotation_restart_requested = true;
            }
            CryptoProvider::secureZero(&next, sizeof(next));
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(
                transport_hash, sizeof(transport_hash));
            closeClient();
            return;
        }
        LanOutboundEnvelope response = {};
        size_t json_length = 0;
        const bool response_ready = makeAuthenticatedEnvelope(
                result_type, &envelope.message_id, response) &&
            serializeControllerRotationResult(
                response, request.rotation_id, request.rotation_hash,
                durable.active, durable.phase, tx_buffer,
                tx_capacity - 4U, json_length) == LanStatus::Ok;
        const bool committed =
            durable.phase == ControllerRotationPhase::Committed;
        CryptoProvider::secureZero(&next, sizeof(next));
        CryptoProvider::secureZero(&current, sizeof(current));
        CryptoProvider::secureZero(&request, sizeof(request));
        CryptoProvider::secureZero(
            transport_hash, sizeof(transport_hash));
        if (!response_ready || !beginTx(
                committed ? TxKind::ControllerRotationCommitResult
                          : TxKind::ControllerRotationResult,
                response, json_length)) {
            if (committed) controller_rotation_restart_requested = true;
            closeClient();
        }
    }

    bool tlsIdentityDescriptorMatches(
        const TlsIdentityDescriptor &left,
        const TlsIdentityDescriptor &right
    ) const {
        return left.generation == right.generation &&
            left.not_before_epoch_ms == right.not_before_epoch_ms &&
            left.not_after_epoch_ms == right.not_after_epoch_ms &&
            CryptoProvider::constantTimeEqual(
                left.certificate_sha256, right.certificate_sha256, 32) &&
            CryptoProvider::constantTimeEqual(
                left.spki_sha256, right.spki_sha256, 32) &&
            CryptoProvider::constantTimeEqual(
                left.private_key_sha256, right.private_key_sha256, 32);
    }

    bool tlsRotationTransactionMatches(
        const LanTlsIdentityRotationRequest &request,
        const TlsIdentityRotationRecord &record
    ) const {
        const uint8_t *rotation_id =
            record.phase == TlsIdentityRotationPhase::Finalized
                ? record.terminal_rotation_id : record.rotation_id;
        const uint8_t *rotation_hash =
            record.phase == TlsIdentityRotationPhase::Finalized
                ? record.terminal_rotation_hash : record.rotation_hash;
        return CryptoProvider::constantTimeEqual(
                request.wrapped.manifest.rotation_id, rotation_id, 16) &&
            CryptoProvider::constantTimeEqual(
                request.wrapped.manifest.rotation_hash,
                rotation_hash, 32);
    }

    bool tlsRotationStageRetryMatches(
        const LanTlsIdentityRotationRequest &request,
        const TlsIdentityRotationRecord &record
    ) const {
        return record.phase == TlsIdentityRotationPhase::StagedNew &&
            tlsRotationTransactionMatches(request, record) &&
            request.wrapped.manifest.from_generation ==
                record.active.generation &&
            tlsIdentityDescriptorMatches(
                request.wrapped.manifest.candidate, record.prepared);
    }

    void processTlsIdentityRotation(
        const LanEnvelope &envelope,
        const uint8_t *body,
        size_t length
    ) {
        if (tls_identity_rotation_store == nullptr ||
            tls_identity_credential_store == nullptr ||
            tls_identity_rotation_record == nullptr ||
            tls_identity_operation_workspace == nullptr ||
            controller_rotation_record == nullptr ||
            state == nullptr || atomic_store == nullptr ||
            blob_store == nullptr ||
            !tlsIdentityRotationRecordValid(
                *tls_identity_rotation_record) ||
            (controller_rotation_record->phase !=
                 ControllerRotationPhase::Stable &&
             controller_rotation_record->phase !=
                 ControllerRotationPhase::Finalized)) {
            closeClient();
            return;
        }
        CryptoProvider::secureZero(
            tls_identity_operation_workspace,
            tls_identity_operation_workspace_capacity);
        LanTlsIdentityRotationRequest *request =
            reinterpret_cast<LanTlsIdentityRotationRequest *>(
                tls_identity_operation_workspace +
                kTlsRotationRequestOffset);
        TlsIdentityCredential *credential_work =
            reinterpret_cast<TlsIdentityCredential *>(
                tls_identity_operation_workspace +
                kTlsRotationCredentialOffset);
        uint8_t *credential_codec = tls_identity_operation_workspace +
            kTlsRotationCodecOffset;
        const size_t credential_codec_capacity =
            tls_identity_operation_workspace_capacity -
            kTlsRotationCodecOffset;
        uint8_t transport_hash[32] = {};
        ControllerChallengeBinding binding = {};
        const ControllerCredentialAuthority &proof_authority =
            controller_rotation_record->active;
        if (parseTlsIdentityRotationRequest(envelope, *request) !=
                LanStatus::Ok ||
            !hashTransportEnvelope(body, length, transport_hash) ||
            authenticateTlsIdentityRotationRequest(
                *state, envelope, *request, proof_authority,
                body, length, tls_leaf_sha256, binding) != LanStatus::Ok) {
            CryptoProvider::secureZero(&binding, sizeof(binding));
            CryptoProvider::secureZero(transport_hash,
                                       sizeof(transport_hash));
            CryptoProvider::secureZero(
                tls_identity_operation_workspace,
                tls_identity_operation_workspace_capacity);
            closeClientAfterPeerFailure();
            return;
        }
        CryptoProvider::secureZero(&binding, sizeof(binding));

        const bool stage = envelope.type == LanMessageType::TlsRotateStage;
        const bool probe = envelope.type == LanMessageType::TlsRotateProbe;
        const bool activate = envelope.type ==
            LanMessageType::TlsRotateActivate;
        if (!stage &&
            (trusted_clock == nullptr ||
             !trusted_clock->credentialActivationAllowed())) {
            CryptoProvider::secureZero(transport_hash,
                                       sizeof(transport_hash));
            CryptoProvider::secureZero(
                tls_identity_operation_workspace,
                tls_identity_operation_workspace_capacity);
            closeClient();
            return;
        }
        LanMessageType result_type = LanMessageType::TlsRotateFinalizeResult;
        if (stage) result_type = LanMessageType::TlsRotateStageResult;
        else if (probe) result_type = LanMessageType::TlsRotateProbeResult;
        else if (activate) result_type =
            LanMessageType::TlsRotateActivateResult;
        CachedLanResult cached = {};
        const LanReplayDisposition replay = inspectLanReplay(
            *state, envelope, transport_hash, cached);
        if (replay != LanReplayDisposition::NewRequest &&
            (replay != LanReplayDisposition::CachedDuplicate ||
             cached.response_kind != static_cast<uint16_t>(result_type))) {
            CryptoProvider::secureZero(transport_hash,
                                       sizeof(transport_hash));
            CryptoProvider::secureZero(
                tls_identity_operation_workspace,
                tls_identity_operation_workspace_capacity);
            closeClient();
            return;
        }

        TlsIdentityRuntimeStatus advanced = TlsIdentityRuntimeStatus::Ready;
        if (replay == LanReplayDisposition::NewRequest) {
            TlsIdentityRotationRecord &record =
                *tls_identity_rotation_record;
            const bool existing_transaction =
                record.phase != TlsIdentityRotationPhase::ActiveOld &&
                record.phase != TlsIdentityRotationPhase::Finalized;
            if (!stage && !tlsRotationTransactionMatches(*request, record)) {
                advanced = TlsIdentityRuntimeStatus::InvalidState;
            } else if (stage) {
                if (existing_transaction) {
                    advanced = tlsRotationStageRetryMatches(*request, record)
                        ? TlsIdentityRuntimeStatus::Advanced
                        : TlsIdentityRuntimeStatus::InvalidState;
                } else {
                    EspTlsIdentityMaterialVerifier material_verifier(
                        state->provisioning.board_id.bytes);
                    advanced = stageTlsIdentityRuntime(
                        *tls_identity_rotation_store,
                        *tls_identity_credential_store,
                        material_verifier, record, request->wrapped,
                        state->provisioning.board_identity_private_key,
                        state->provisioning.ota_public_key,
                        controller_rotation_workspace,
                        controller_rotation_workspace_capacity,
                        *credential_work, credential_codec,
                        credential_codec_capacity);
                }
            } else if (probe) {
                const bool bounded = now_epoch_ms != 0 &&
                    request->deadline_epoch_ms > now_epoch_ms &&
                    request->deadline_epoch_ms - now_epoch_ms <=
                        rangelink::protocol::
                            kLanTlsIdentityRotationMaximumProbeWindowMs;
                const bool idempotent =
                    record.phase == TlsIdentityRotationPhase::ProbeNew &&
                    request->deadline_epoch_ms ==
                        record.probe_deadline_epoch_ms;
                advanced = idempotent
                    ? TlsIdentityRuntimeStatus::Advanced
                    : bounded ? beginTlsIdentityRuntimeProbe(
                        *tls_identity_rotation_store, record,
                        now_epoch_ms, request->deadline_epoch_ms,
                        controller_rotation_workspace,
                        controller_rotation_workspace_capacity)
                    : TlsIdentityRuntimeStatus::InvalidArgument;
            } else if (activate) {
                const bool bounded = now_epoch_ms != 0 &&
                    request->deadline_epoch_ms > now_epoch_ms &&
                    request->deadline_epoch_ms - now_epoch_ms <=
                        rangelink::protocol::
                            kLanTlsIdentityRotationOldIdentityGraceMs;
                EspPersistentTlsIdentityStateStore active_store(
                    *state, *atomic_store, *blob_store);
                const bool idempotent =
                    record.phase == TlsIdentityRotationPhase::GraceOld &&
                    request->deadline_epoch_ms ==
                        record.grace_deadline_epoch_ms;
                advanced = idempotent
                    ? TlsIdentityRuntimeStatus::Advanced
                    : bounded ? activateTlsIdentityRuntime(
                        *tls_identity_rotation_store,
                        *tls_identity_credential_store, active_store,
                        record, now_epoch_ms,
                        request->deadline_epoch_ms,
                        controller_rotation_workspace,
                        controller_rotation_workspace_capacity,
                        *credential_work, credential_codec,
                        credential_codec_capacity)
                    : TlsIdentityRuntimeStatus::InvalidArgument;
            } else {
                advanced = finalizeTlsIdentityRuntime(
                    *tls_identity_rotation_store,
                    *tls_identity_credential_store,
                    record, now_epoch_ms,
                    controller_rotation_workspace,
                    controller_rotation_workspace_capacity);
            }
            if (advanced != TlsIdentityRuntimeStatus::Advanced) {
                CryptoProvider::secureZero(transport_hash,
                                           sizeof(transport_hash));
                CryptoProvider::secureZero(
                    tls_identity_operation_workspace,
                    tls_identity_operation_workspace_capacity);
                closeClient();
                return;
            }
            if (!recordInboundResult(
                    envelope, transport_hash, result_type,
                    tls_identity_rotation_record->record_generation)) {
                runtime_faulted = true;
                if (probe || activate) {
                    tls_identity_rotation_restart_requested = true;
                }
                CryptoProvider::secureZero(transport_hash,
                                           sizeof(transport_hash));
                CryptoProvider::secureZero(
                    tls_identity_operation_workspace,
                    tls_identity_operation_workspace_capacity);
                closeClient();
                return;
            }
        }

        LanOutboundEnvelope response = {};
        size_t json_length = 0;
        const bool response_ready = makeAuthenticatedEnvelope(
                result_type, &envelope.message_id, response) &&
            serializeTlsIdentityRotationResult(
                response, *tls_identity_rotation_record,
                tx_buffer, tx_capacity - 4U, json_length) == LanStatus::Ok;
        CryptoProvider::secureZero(transport_hash,
                                   sizeof(transport_hash));
        CryptoProvider::secureZero(
            tls_identity_operation_workspace,
            tls_identity_operation_workspace_capacity);
        const bool restart = probe || activate;
        if (!response_ready || !beginTx(
                restart ? TxKind::TlsIdentityRotationRestartResult
                        : TxKind::TlsIdentityRotationResult,
                response, json_length)) {
            if (restart) tls_identity_rotation_restart_requested = true;
            closeClient();
        }
    }

    void processAuthenticated(
        const LanEnvelope &envelope,
        const uint8_t *body,
        size_t length
    ) {
        if (!envelopeMatchesAuthenticatedSession(envelope) ||
            validateLanSecretFieldPlacement(envelope) != LanStatus::Ok ||
            validateLanFreshness(envelope, now_epoch_ms) != LanStatus::Ok) {
            closeClient();
            return;
        }
        if (controller_rotation_restart_requested) {
            closeClient();
            return;
        }
        if (tls_identity_rotation_restart_requested) {
            closeClient();
            return;
        }
        if (envelope.type == LanMessageType::MigrationOpen) {
            processMaintenanceOpen(envelope, body, length, false);
            return;
        }
        if (envelope.type == LanMessageType::MigrationCutover) {
            processMaintenanceCutover(envelope, body, length, false);
            return;
        }
        if (envelope.type == LanMessageType::ControllerRotatePrepare ||
            envelope.type == LanMessageType::ControllerRotateProve ||
            envelope.type == LanMessageType::ControllerRotateCommit) {
            processControllerRotation(envelope, body, length);
            return;
        }
        if (envelope.type == LanMessageType::TlsRotateStage ||
            envelope.type == LanMessageType::TlsRotateProbe ||
            envelope.type == LanMessageType::TlsRotateActivate ||
            envelope.type == LanMessageType::TlsRotateFinalize) {
            processTlsIdentityRotation(envelope, body, length);
            return;
        }
        if (envelope.type != LanMessageType::RegistrationDecision &&
            envelope.type != LanMessageType::ThresholdSet) {
            closeClient();
            return;
        }
        uint8_t transport_hash[32] = {};
        if (!hashTransportEnvelope(body, length, transport_hash)) {
            closeClient();
            return;
        }
        CachedLanResult cached = {};
        const LanReplayDisposition replay = inspectLanReplay(
            *state, envelope, transport_hash, cached);
        if (replay != LanReplayDisposition::NewRequest &&
            replay != LanReplayDisposition::CachedDuplicate) {
            CryptoProvider::secureZero(transport_hash,
                                       sizeof(transport_hash));
            closeClient();
            return;
        }
        if (envelope.type == LanMessageType::RegistrationDecision) {
            processDecision(envelope, transport_hash, cached, replay);
        } else {
            processThreshold(envelope, transport_hash, cached, replay);
        }
        CryptoProvider::secureZero(transport_hash, sizeof(transport_hash));
    }

    void processFrame(const uint8_t *body, size_t length) {
        // Version 1 opts in to batching only. Version 2 also declares that
        // this authenticated Hub understands retirement of completed deleted
        // records during a physical phone-registration window. Neither frame
        // itself mutates the durable minor, receipts, or authorizations.
        if (length >= 4 && memcmp(body, "RLT", 3) == 0 && body[3] >= '1' && body[3] <= '4') {
            char binding[23] = {};
            size_t binding_length = 0;
            if (length != 26 || client_phase != ClientPhase::Authenticated ||
                !active_peer_authenticated || now_epoch_ms == 0 ||
                mandatory_snapshot_pending || core::fixedBytesAreZero(active_session_nonce) ||
                tx_buffer == nullptr || tx_capacity < 31 || tx_length != 0 ||
                ranging_batch_enabled || owner_recovery_window_active ||
                owner_recovery_restart_requested || controller_rotation_restart_requested ||
                tls_identity_rotation_restart_requested || migration_normal_lan_frozen ||
                encodeBase64UrlExact(active_session_nonce.bytes, 16, binding,
                    sizeof(binding), binding_length) != LanStatus::Ok || binding_length != 22 ||
                !CryptoProvider::constantTimeEqual(body + 4,
                    reinterpret_cast<const uint8_t *>(binding), 22)) {
                closeClient();
                return;
            }
            result_confirmation_enabled = body[3] >= '3';
            batch_ack_enabled = body[3] == '4';
            deleted_retirement_requested = body[3] != '1';
            memcpy(tx_buffer, "RLU", 3);
            tx_buffer[3] = body[3];
            memcpy(tx_buffer + 4, binding, 22);
            tx_buffer[26] = 1;
            const LanOutboundEnvelope response = {};
            if (!beginTx(TxKind::TelemetryBatchConfiguration, response, 27)) closeClient();
            return;
        }
        if (length >= 4 && memcmp(body, "RLF4", 4) == 0) {
            char binding[23] = {};
            size_t binding_length = 0;
            uint64_t sequence = 0;
            if (length != 46 || !batch_ack_enabled || !ranging_batch_enabled ||
                !active_peer_authenticated || client_phase != ClientPhase::Authenticated ||
                !readPaddedCounter(body + 26, sequence) || sequence != pending_batch_sequence ||
                encodeBase64UrlExact(active_session_nonce.bytes, 16, binding, sizeof(binding),
                    binding_length) != LanStatus::Ok || binding_length != 22 ||
                !CryptoProvider::constantTimeEqual(body + 4,
                    reinterpret_cast<const uint8_t *>(binding), 22)) {
                closeClient();
                return;
            }
            pending_batch_sequence = 0;
#if defined(RANGELINK_INTEGRATION)
            ++tx_diagnostics.batch_acks;
#endif
            return;
        }
        if (length >= 4 && memcmp(body, "RLA3", 4) == 0) {
            char binding[23] = {};
            size_t binding_length = 0;
            uint64_t epoch = 0, generation = 0;
            if (length != 66 || !result_confirmation_enabled || !ranging_batch_enabled ||
                client_phase != ClientPhase::Authenticated || !active_peer_authenticated ||
                active_protocol_minor != rangelink::protocol::kLanCurrentMinor ||
                mandatory_snapshot_pending || tx_length != 0 || tx_buffer == nullptr || tx_capacity < 71 ||
                receipt_store == nullptr || owner_recovery_window_active || owner_recovery_restart_requested ||
                migration_normal_lan_frozen || controller_rotation_restart_requested || tls_identity_rotation_restart_requested ||
                encodeBase64UrlExact(active_session_nonce.bytes, 16, binding, sizeof(binding), binding_length) != LanStatus::Ok ||
                binding_length != 22 || !CryptoProvider::constantTimeEqual(body + 4,
                    reinterpret_cast<const uint8_t *>(binding), 22) ||
                !readPaddedCounter(body + 26, epoch) || !readPaddedCounter(body + 46, generation) ||
                receipt_journal.acknowledgeReported(*receipt_store, epoch, generation) != LanReceiptJournalStatus::Ok) {
                closeClient();
                return;
            }
            memcpy(tx_buffer, "RLK3", 4);
            memcpy(tx_buffer + 4, body + 4, 62);
            tx_buffer[66] = 1;
            const LanOutboundEnvelope response = {};
            if (!beginTx(TxKind::ReceiptAcknowledgement, response, 67)) closeClient();
            return;
        }
        if (length >= 4 && memcmp(body, "RLP1", 4) == 0) {
            WifiPowerSettings settings = {};
            if (client_phase != ClientPhase::Authenticated || !active_peer_authenticated ||
                now_epoch_ms == 0 || wifi_power_policy == nullptr ||
                owner_recovery_window_active || owner_recovery_restart_requested ||
                controller_rotation_restart_requested || tls_identity_rotation_restart_requested ||
                migration_normal_lan_frozen ||
                !parseWifiPowerConfiguration(body, length, active_session_nonce.bytes, settings)) {
                closeClient();
                return;
            }
            const bool applied = wifi_power_policy->configure(settings, now_monotonic_ms);
            memcpy(tx_buffer, "RLQ1", 4);
            memcpy(tx_buffer + 4, body + 4, 27);
            tx_buffer[31] = applied ? 1 : 0;
            Serial.printf("[RANGELINK][POWERBANK] configured=%u periodic=%u period_min=%u active_sec=%u\n",
                applied ? 1U : 0U, settings.periodic ? 1U : 0U,
                static_cast<unsigned>(settings.period_minutes),
                static_cast<unsigned>(settings.active_seconds));
            const LanOutboundEnvelope response = {};
            if (!beginTx(TxKind::WifiPowerConfiguration, response,
                         kWifiPowerReplyBytes)) closeClient();
            return;
        }
        // This optional credential frame is usable only on the exact live TLS
        // connection AFTER authenticated Hello and mandatory snapshot. Its
        // random session binding and once-only latch prevent queued/replayed
        // settings from another connection; raw key bytes never enter a WAL.
        if (length >= 4 && memcmp(body, "RLE1", 4) == 0) {
            uint8_t key[32] = {};
            if (client_phase != ClientPhase::Authenticated || !active_peer_authenticated ||
                now_epoch_ms == 0 || application == nullptr ||
                registration_configured_for_session || owner_recovery_window_active ||
                owner_recovery_restart_requested || controller_rotation_restart_requested ||
                tls_identity_rotation_restart_requested || migration_normal_lan_frozen ||
                !parseRegistrationConfiguration(body, length, active_session_nonce.bytes, key)) {
                CryptoProvider::secureZero(key, sizeof(key));
                closeClient();
                return;
            }
            registration_configured_for_session = true;
            RegistrationAccess *access = application->registrationAccess();
            const bool applied = access != nullptr && access->configure(key);
            CryptoProvider::secureZero(key, sizeof(key));
            memcpy(tx_buffer, "RLA1", 4);
            memcpy(tx_buffer + 4, body + 4, 22);
            tx_buffer[26] = applied ? 1 : 0;
            const LanOutboundEnvelope response = {};
            if (!beginTx(TxKind::RegistrationConfiguration, response,
                    kRegistrationConfigurationReplyBytes)) closeClient();
            return;
        }
        LanEnvelope envelope = {};
        if (parseLanEnvelope(body, length, envelope) != LanStatus::Ok) {
            closeClientAfterPeerFailure();
            return;
        }
        if (sticky_migration_boot && migration_transport != nullptr &&
            client_phase == ClientPhase::AwaitingAuthentication) {
            if (envelope.type != LanMessageType::MigrationResume) {
                closeClientAfterPeerFailure();
                return;
            }
            active_session_nonce = envelope.session_nonce;
            const Role1MigrationLanTransportStatus accepted =
                migration_transport->acceptStickyResume(
                    body, length, tls_leaf_sha256,
                    now_monotonic_ms, now_epoch_ms);
            if (accepted !=
                    Role1MigrationLanTransportStatus::NeedExactOutput) {
                if (!migration_transport->frozenShutdownRequired()) {
                    closeClientAfterPeerFailure();
                }
                return;
            }
            client_phase = ClientPhase::Migration;
            phase_started_ms = now_monotonic_ms;
            migration_tls_io.bind(tls);
            markActivePeerAuthenticated();
            return;
        }
        if (owner_recovery_restart_requested) {
            closeClient();
            return;
        }
        if (owner_recovery_window_active) {
            if (envelope.type == LanMessageType::OwnerRecoveryChallenge) {
                processOwnerRecoveryChallenge(envelope);
            } else if (envelope.type ==
                           LanMessageType::OwnerRecoveryAuthorize) {
                processOwnerRecoveryAuthorize(envelope);
            } else {
                closeClientAfterPeerFailure();
            }
            return;
        }
        if (envelope.type == LanMessageType::OwnerRecoveryChallenge ||
            envelope.type == LanMessageType::OwnerRecoveryAuthorize) {
            closeClientAfterPeerFailure();
            return;
        }
        if (envelope.type == LanMessageType::PairingClaimRequest ||
            envelope.type == LanMessageType::PairingButtonRequest) {
            processClaim(envelope, body, length);
        } else if (envelope.type == LanMessageType::HelloRequest) {
            processHello(envelope, body, length);
        } else if (envelope.type == LanMessageType::MigrationOpen &&
                   client_phase == ClientPhase::AwaitingAuthentication) {
            processMaintenanceOpen(envelope, body, length, true);
        } else if (envelope.type == LanMessageType::MigrationCutover &&
                   client_phase == ClientPhase::AwaitingAuthentication) {
            processMaintenanceCutover(envelope, body, length, true);
        } else {
            processAuthenticated(envelope, body, length);
        }
    }

    bool pumpRead() {
        if (tls == nullptr || tx_length != 0 ||
            inbound_frame.processing()) {
            return false;
        }
        ScopedTlsRecordMemoryLease memory_lease;
        if (!memory_lease.valid()) return false;
        const ProductionLanInboundFrame::WritableRegion region =
            inbound_frame.writable();
        if (!region.valid()) {
            closeClientAfterPeerFailure();
            return true;
        }
        const size_t request = region.capacity < kTlsReadChunkBytes
            ? region.capacity : kTlsReadChunkBytes;
        const ssize_t received = esp_tls_conn_read(
            tls, region.data, request);
        if (received > 0) {
            const ProductionLanInboundStatus committed =
                inbound_frame.commit(static_cast<size_t>(received));
            if (committed == ProductionLanInboundStatus::InvalidLength ||
                committed == ProductionLanInboundStatus::InvalidState) {
                // Length rejection happens immediately after the four-byte
                // header, before any body read, parse, authentication, or
                // per-peer allocation.  Pre-auth peers also enter cooldown.
                closeClientAfterPeerFailure();
                return true;
            }
            if (committed == ProductionLanInboundStatus::FrameReady) {
                ProductionLanInboundFrame::Lease complete =
                    inbound_frame.acquire();
                if (!complete.valid()) {
                    closeClientAfterPeerFailure();
                    return true;
                }
                processFrame(complete.data(), complete.size());
                // Release scrubs the complete 4 KiB INTERNAL body arena even
                // when processFrame synchronously closed or stopped the peer.
                complete.reset();
            }
            return true;
        }
        if (received == 0) {
#if defined(RANGELINK_INTEGRATION)
            diagnostic::tlsFailure(true, 0);
#endif
            closeClient();
            return true;
        }
        if (!isWantIo(received)) {
#if defined(RANGELINK_INTEGRATION)
            diagnostic::tlsFailure(true, static_cast<int32_t>(received));
            Serial.printf("[RANGELINK][INTEGRATION] TLS IO read result=%d bytes=%u free=%u largest=%u\n",
                static_cast<int>(received), static_cast<unsigned>(request),
                static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
                static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
#endif
            closeClient();
            return true;
        }
        return false;
    }

    bool buildSnapshot(bool mandatory) {
        const core::RequestId *correlation = nullptr;
        if (mandatory) {
            correlation = &mandatory_snapshot_correlation;
        } else if (force_snapshot_has_correlation) {
            correlation = &force_snapshot_correlation;
        }
        LanOutboundEnvelope envelope = {};
        if (!makeAuthenticatedEnvelope(
                LanMessageType::Snapshot, correlation, envelope)) {
            return false;
        }
        size_t json_length = 0;
        const uint64_t revision = state->board_revision;
        LanSnapshotReceipts empty_receipts = {};
        const LanSnapshotReceipts *receipts = nullptr;
        if (active_protocol_minor ==
            rangelink::protocol::kLanCurrentMinor) {
            if (mandatory) {
                if (!pending_snapshot_receipts_valid) {
                    runtime_faulted = true;
                    return false;
                }
                receipts = &pending_snapshot_receipts;
            } else {
                if (!receipt_journal.loaded() ||
                    receipt_journal.quarantined()) {
                    runtime_faulted = true;
                    return false;
                }
                empty_receipts.receipt_epoch =
                    receipt_journal.record().receipt_epoch;
                empty_receipts.receipt_generation =
                    receipt_journal.record().receipt_generation;
                receipts = &empty_receipts;
            }
        }
        const LanStatus serialized = serializeSnapshotWithReceipts(
            envelope, *state, receipts, tx_buffer,
            tx_capacity - 4U, json_length);
        CryptoProvider::secureZero(&empty_receipts,
                                   sizeof(empty_receipts));
        if (serialized != LanStatus::Ok) {
            runtime_faulted = true;
            return false;
        }
        return beginTx(
            mandatory ? TxKind::MandatorySnapshot : TxKind::Snapshot,
            envelope, json_length, revision);
    }

    bool currentRecordForEvent(
        const ProductionUwbEvent &event,
        const PersistentRegistration *&record,
        core::RequestId &record_id
    ) {
        record = nullptr;
        core::clearFixedBytes(record_id);
        if (!productionUwbDistanceMeasurementValid(event) || event.record_index >=
                kPersistentRegistrationCapacity || event.observed_epoch_ms == 0 ||
            event.observed_epoch_ms > now_epoch_ms ||
            now_epoch_ms - event.observed_epoch_ms > kRawSampleMaximumAgeMs) {
            return false;
        }
        const PersistentRegistration &candidate =
            state->registrations[event.record_index];
        if (!candidate.occupied || candidate.tombstone || candidate.deleted ||
            candidate.state != PersistentRegistrationState::Approved ||
            candidate.credential_generation == 0 ||
            event.status_generation != candidate.status_generation ||
            event.policy_revision != candidate.policy_revision ||
            !core::fixedBytesEqual(event.registration_id,
                                   candidate.registration_id) ||
            !core::fixedBytesEqual(event.device_id, candidate.device_id) ||
            makeLanRecordId(state->provisioning.board_id,
                            candidate.registration_id, record_id) !=
                LanStatus::Ok) return false;
        record = &candidate;
        return true;
    }

    bool buildRangingEvent(
        const ProductionUwbEvent &event
    ) {
        const PersistentRegistration *record = nullptr;
        core::RequestId record_id = {};
        if (!currentRecordForEvent(event, record, record_id) ||
            event.distance_mm < -1000 || event.distance_mm > 99000) return false;
        LanRangingEventPayload payload = {};
        payload.record_id = record_id;
        payload.registration_id = record->registration_id;
        payload.device_id = record->device_id;
        payload.credential_generation = record->credential_generation;
        payload.status_generation = record->status_generation;
        payload.board_revision = record->status_generation;
        payload.policy_revision = record->policy_revision;
        uint64_t &sequence = sample_sequence[event.record_index];
        if (sequence == UINT64_MAX) return false;
        payload.sample_sequence = sequence + 1U;
        payload.distance_mm = event.distance_mm;
        payload.quality = event.quality <= 0 ? 0
            : event.quality >= 100 ? 100
            : static_cast<uint8_t>(event.quality);
        payload.measured_at_ms = event.observed_epoch_ms;
        LanOutboundEnvelope envelope = {};
        if (!makeAuthenticatedEnvelope(
                LanMessageType::RangingSample,
                nullptr, envelope)) return false;
        const LanSessionIdentityStrings *session_identity = nullptr;
        const LanRecordIdentityStrings *record_identity = nullptr;
        if (!ensureCachedSessionIdentity(envelope, session_identity) ||
            !ensureCachedRecordIdentity(event.record_index, *record,
                                        record_identity)) {
            closeClient();
            return false;
        }
        size_t json_length = 0;
        const LanStatus serialized = serializeRangingEvent(
            envelope, payload, *session_identity, *record_identity,
            tx_buffer, tx_capacity - 4U, json_length);
        const bool queued = serialized == LanStatus::Ok && beginTx(
            TxKind::RangingSample,
            envelope, json_length);
        if (queued) sequence = payload.sample_sequence;
        else closeClient();
        return queued;
    }

    bool buildRangingBatch(uint8_t mask) {
        // Only this LAN/Arduino owner mutates latest_samples and cache entries.
        // These borrowed views are consumed before the function returns; TX
        // owns serialized bytes thereafter, independently of new samples.
        LanRangingBatchItem items[kPersistentRegistrationCapacity] = {};
        size_t count = 0;
        for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
            if ((mask & (1U << index)) == 0) continue;
            const PersistentRegistration *record = nullptr;
            core::RequestId record_id = {};
            const ProductionUwbEvent &event = latest_samples[index];
            if (!currentRecordForEvent(event, record, record_id) ||
                sample_sequence[index] == UINT64_MAX) {
                if (batch_ack_enabled) {
                    // A rejected sample cannot start a V4 send interval. Drop
                    // this observation so idle loops do not keep validating it.
                    sample_pending[index] = false;
                    CryptoProvider::secureZero(&latest_samples[index], sizeof(latest_samples[index]));
                }
                continue;
            }
            const LanRecordIdentityStrings *identity = nullptr;
            if (!ensureCachedRecordIdentity(static_cast<uint8_t>(index), *record, identity)) return false;
            items[count++] = {&event, record, identity, sample_sequence[index] + 1U};
        }
        if (count == 0) return false;
        LanOutboundEnvelope envelope = {};
        const LanSessionIdentityStrings *session_identity = nullptr;
        if (!makeAuthenticatedEnvelope(LanMessageType::RangingBatch, nullptr, envelope) ||
            !ensureCachedSessionIdentity(envelope, session_identity)) {
            closeClient();
            return false;
        }
        size_t json_length = 0;
        if (serializeRangingBatch(envelope, *session_identity, items, count,
                tx_buffer, tx_capacity - 4U, json_length) != LanStatus::Ok ||
            !beginTx(TxKind::RangingSample, envelope, json_length)) {
            // Never continue a live stream after consuming an unsent envelope
            // sequence. A new authenticated Hello reanchors the receive floor.
            closeClient();
            return false;
        }
        for (size_t index = 0; index < count; ++index) {
            const uint8_t record = items[index].sample->record_index;
            sample_sequence[record] = items[index].sample_sequence;
            sample_pending[record] = false;
            CryptoProvider::secureZero(&latest_samples[record], sizeof(latest_samples[record]));
        }
        if (batch_ack_enabled) {
            pending_batch_sequence = envelope.sequence;
            last_sample_stream_sent_ms = now_monotonic_ms;
        }
        return true;
    }

    bool scheduleSample() {
        if (legacy_sample_mask == 0) {
            if (!rawSampleCadenceDue(last_sample_stream_sent_ms, now_monotonic_ms,
                                     kRawSampleStreamIntervalMs)) return false;
            // V4 starts its interval when a batch is queued. An empty scan
            // must leave the first measurement after an idle period eligible.
            if (!batch_ack_enabled) last_sample_stream_sent_ms = now_monotonic_ms;
            uint8_t mask = 0;
            for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
                if (!sample_pending[index]) continue;
                const ProductionUwbEvent &event = latest_samples[index];
                if (now_monotonic_ms < event.observed_monotonic_ms ||
                    now_monotonic_ms - event.observed_monotonic_ms > kRawSampleMaximumAgeMs) {
                    sample_pending[index] = false;
                    CryptoProvider::secureZero(&latest_samples[index], sizeof(latest_samples[index]));
                    continue;
                }
                mask |= static_cast<uint8_t>(1U << index);
            }
            if (mask == 0) return false;
            if (ranging_batch_enabled) return buildRangingBatch(mask);
            // Legacy peers still receive individual wire envelopes, but every
            // phone selected at this shared tick is flushed without a per-phone
            // timer. New arrivals wait in their latest slot, never in a backlog.
            legacy_sample_mask = mask;
        }
        for (size_t offset = 0; offset < kPersistentRegistrationCapacity; ++offset) {
            const uint8_t index = static_cast<uint8_t>((next_sample_index + offset) % kPersistentRegistrationCapacity);
            const uint8_t bit = static_cast<uint8_t>(1U << index);
            if ((legacy_sample_mask & bit) == 0) continue;
            legacy_sample_mask &= static_cast<uint8_t>(~bit);
            if (!sample_pending[index]) continue;
            const ProductionUwbEvent &event = latest_samples[index];
            next_sample_index = static_cast<uint8_t>((index + 1U) % kPersistentRegistrationCapacity);
            if (now_monotonic_ms < event.observed_monotonic_ms ||
                now_monotonic_ms - event.observed_monotonic_ms > kRawSampleMaximumAgeMs) continue;
            if (buildRangingEvent(event)) {
                sample_pending[index] = false;
                CryptoProvider::secureZero(&latest_samples[index], sizeof(latest_samples[index]));
                return true;
            }
        }
        return false;
    }

    bool buildHeartbeat() {
        LanOutboundEnvelope envelope = {};
        if (!makeAuthenticatedEnvelope(
                LanMessageType::Heartbeat, nullptr, envelope)) return false;
        size_t json_length = 0;
        const LanStatus serialized = serializeHeartbeat(
            envelope, state->board_revision, now_monotonic_ms,
            tx_buffer, tx_capacity - 4U, json_length);
        return serialized == LanStatus::Ok &&
            beginTx(TxKind::Heartbeat, envelope, json_length);
    }

    bool scheduleOutput(bool can_start_sample) {
        if (tx_length != 0 || tls == nullptr ||
            migration_v4_boundary_latched ||
            migration_normal_lan_frozen) return false;
        if (mandatory_snapshot_pending) return buildSnapshot(true);
        if (client_phase != ClientPhase::Authenticated) return false;
        if (force_snapshot ||
            state->board_revision != last_sent_board_revision) {
            return buildSnapshot(false);
        }
        if (pending_batch_sequence != 0 && now_monotonic_ms >= last_sample_stream_sent_ms &&
            now_monotonic_ms - last_sample_stream_sent_ms >= kMessageLifetimeMs) {
            closeClient();
            return false;
        }
        if (now_monotonic_ms >= last_heartbeat_ms &&
            now_monotonic_ms - last_heartbeat_ms >=
                kHeartbeatIntervalMs) return buildHeartbeat();
        if (pending_batch_sequence != 0) return false;
        // The Hub cannot consume telemetry while committing its initial
        // snapshot. Keep replacing the latest sample for each phone until
        // negotiation completes. Heartbeats above still run, and a peer
        // without batch support can fall back to legacy after the deadline.
        if (!ranging_batch_enabled && legacy_sample_mask == 0 &&
            now_monotonic_ms >= phase_started_ms &&
            now_monotonic_ms - phase_started_ms < kApplicationHelloTimeoutMs) return false;
        return can_start_sample && scheduleSample();
    }

    void pumpScheduledOutput() {
        // Leave observations in the per-phone latest slots until the first
        // TLS write can be attempted. Once attempted, all retries use the
        // same serialized frame, including after WANT_WRITE or a short write.
        ScopedTlsRecordMemoryLease memory_lease;
        if (scheduleOutput(memory_lease.valid())) writeQueuedFrame(memory_lease);
    }

    void completeFrozenMigrationShutdown() {
        if (migration_transport == nullptr ||
            !migration_transport->frozenShutdownRequired()) {
            return;
        }
        // Reciprocal close has already completed on the success path.  This
        // teardown only destroys transport objects after the service made the
        // durable terminal decision; destruction is never treated as TLS
        // close evidence.
        suppress_migration_disconnect = true;
        stopServer();
        suppress_migration_disconnect = false;
        discardTransientTelemetry();
        (void)migration_transport->
            confirmFrozenTransportShutdownAndPiiScrub();
    }

    void closeFailedMigrationAttempt() {
        suppress_migration_disconnect = true;
        closeClient(false, false);
        suppress_migration_disconnect = false;
        discardTransientTelemetry();
    }

    void runMigrationLoop() {
        if (migration_transport == nullptr || tls == nullptr) {
            runtime_faulted = true;
            closeClient();
            return;
        }
        (void)migration_transport->tick(now_monotonic_ms);
        if (migration_transport->frozenShutdownRequired()) {
            completeFrozenMigrationShutdown();
            return;
        }
        if (migration_transport->exactOutputRequired()) {
            const Role1MigrationLanTransportStatus pumped =
                migration_transport->pumpExactOutput(
                    migration_tls_io, migration_tls_io);
            if (migration_transport->frozenShutdownRequired()) {
                completeFrozenMigrationShutdown();
            } else if (pumped ==
                           Role1MigrationLanTransportStatus::ServiceFailure ||
                       pumped ==
                           Role1MigrationLanTransportStatus::ProtocolFault ||
                       pumped ==
                           Role1MigrationLanTransportStatus::Rejected ||
                       pumped ==
                           Role1MigrationLanTransportStatus::InvalidState) {
                const bool retry_sticky =
                    migration_transport->stickyResumeOnly();
                closeFailedMigrationAttempt();
                if (!retry_sticky) runtime_faulted = true;
            }
            return;
        }
        if (!migration_transport->rawInputPermitted()) {
            if (migration_transport->stickyResumeOnly()) {
                closeFailedMigrationAttempt();
            } else {
                runtime_faulted = true;
                closeFailedMigrationAttempt();
            }
            return;
        }

        const size_t read_capacity = tx_capacity < kTlsReadChunkBytes
            ? tx_capacity : kTlsReadChunkBytes;
        if (tx_buffer == nullptr || read_capacity == 0) {
            runtime_faulted = true;
            closeFailedMigrationAttempt();
            return;
        }
        ScopedTlsRecordMemoryLease memory_lease;
        if (!memory_lease.valid()) return;
        const ssize_t received = esp_tls_conn_read(
            tls, tx_buffer, read_capacity);
        if (received > 0) {
            const size_t received_length =
                static_cast<size_t>(received);
            size_t offset = 0;
            while (offset < received_length &&
                   migration_transport->rawInputPermitted()) {
                size_t consumed = 0;
                const Role1MigrationLanTransportStatus accepted =
                    migration_transport->receiveRaw(
                        tx_buffer + offset, received_length - offset,
                        now_monotonic_ms, consumed);
                if (consumed == 0 ||
                    consumed > received_length - offset ||
                    accepted == Role1MigrationLanTransportStatus::
                        ProtocolFault) {
                    CryptoProvider::secureZero(
                        tx_buffer, received_length);
                    closeFailedMigrationAttempt();
                    return;
                }
                offset += consumed;
            }
            const bool exact_consumption = offset == received_length;
            CryptoProvider::secureZero(tx_buffer, received_length);
            if (!exact_consumption) {
                closeFailedMigrationAttempt();
                return;
            }
            if (migration_transport->frozenShutdownRequired()) {
                completeFrozenMigrationShutdown();
            }
            return;
        }
        if (received == 0 || !isWantIo(received)) {
            (void)migration_transport->disconnect(now_monotonic_ms);
            closeFailedMigrationAttempt();
        }
    }

    void runLoop(
        uint64_t monotonic_ms,
        uint64_t epoch_ms,
        ProductionEpochClock *clock
    ) {
        if (inbound_frame.processing()) {
            // loop() is single-owner and non-reentrant.  A callback attempting
            // to re-enter cannot obtain or overwrite the leased RX body.
            runtime_faulted = true;
            return;
        }
        trusted_clock = clock;
#if defined(RANGELINK_INTEGRATION)
        const uint64_t diagnostic_now = diagnosticNowMs();
        tx_diagnostics.loop(diagnostic_now, monotonic_ms);
        if (diagnostic_now - diagnostic_report_ms >= 5000U) {
            diagnostic_report_ms = diagnostic_now;
            Serial.printf("[RANGELINK][INTEGRATION] LAN trace now=%llu input_max=%llu loop_gap=%llu pending=%llu queued=%llu done=%llu acks=%llu abandoned=%llu gate=%llu want=%llu first_max=%llu age_max=%llu call_us=%llu bytes=%llu\n",
                static_cast<unsigned long long>(diagnostic_now),
                static_cast<unsigned long long>(tx_diagnostics.input_max_ms),
                static_cast<unsigned long long>(tx_diagnostics.loop_gap_max_ms),
                static_cast<unsigned long long>(tx_diagnostics.pending ? diagnostic_now - tx_diagnostics.queued_ms : 0),
                static_cast<unsigned long long>(tx_diagnostics.queued),
                static_cast<unsigned long long>(tx_diagnostics.done),
                static_cast<unsigned long long>(tx_diagnostics.batch_acks),
                static_cast<unsigned long long>(tx_diagnostics.abandoned),
                static_cast<unsigned long long>(tx_diagnostics.gate),
                static_cast<unsigned long long>(tx_diagnostics.want),
                static_cast<unsigned long long>(tx_diagnostics.first_max_ms),
                static_cast<unsigned long long>(tx_diagnostics.age_max_ms),
                static_cast<unsigned long long>(tx_diagnostics.call_max_us),
                static_cast<unsigned long long>(tx_diagnostics.bytes));
        }
#endif
        // BLE, radio and event processing can span multiple telemetry periods.
        // Use a fresh, paired clock for LAN work. Preserve bootstrap-only calls.
        if (epoch_ms != 0 && clock != nullptr) epoch_ms = clock->nowEpochMs(&monotonic_ms);
        now_monotonic_ms = monotonic_ms;
        now_epoch_ms = epoch_ms;
        // GATT may have stopped while a cancelled ECC worker was still
        // running. Reap its suspended stack here as well so maintenance or
        // clock-recovery TLS cannot remain deferred awaiting a GATT loop.
        if (application != nullptr) application->releaseCompletedRenewalTask();
        if (owner_recovery_window_active &&
            (owner_recovery_window_deadline_ms == 0 ||
             monotonic_ms >= owner_recovery_window_deadline_ms)) {
            if (!closeExpiredOwnerRecoveryWindow()) runtime_faulted = true;
            return;
        }
        if (owner_recovery_restart_requested) {
            closeClient();
            return;
        }
        if (migration_transport != nullptr &&
            migration_transport->frozenShutdownRequired()) {
            completeFrozenMigrationShutdown();
            return;
        }
        if (!server_running || runtime_faulted) {
            if (runtime_faulted) closeClient();
            return;
        }
        if (client_phase == ClientPhase::None) {
            acceptClient();
            return;
        }
        if (client_phase == ClientPhase::Handshaking) {
            pumpHandshake();
            return;
        }
        if (client_phase == ClientPhase::Migration) {
            runMigrationLoop();
            return;
        }
        if (tx_length != 0) {
            pumpWrite();
            return;
        }
        if (mandatory_snapshot_pending) {
            if (!scheduleOutput(false)) closeClient();
            else pumpWrite();
            return;
        }
        if (client_phase == ClientPhase::AwaitingAuthentication &&
            (monotonic_ms < phase_started_ms ||
             monotonic_ms - phase_started_ms >
                kApplicationHelloTimeoutMs)) {
            closeClientAfterPeerFailure();
            return;
        }
        const bool read_progress = pumpRead();
        if (client_phase == ClientPhase::None || tx_length != 0 ||
            read_progress) return;
        if (client_phase == ClientPhase::Authenticated && active_peer_authenticated &&
            deleted_retirement_enabled && application != nullptr &&
            !migration_normal_lan_frozen && !owner_recovery_window_active &&
            !controller_rotation_restart_requested && !tls_identity_rotation_restart_requested) {
            size_t reclaimed = 0;
            const auto reclaimed_status = application->reclaimDeletedRegistrations(
                receipt_journal, true, now_epoch_ms, reclaimed);
            if (reclaimed_status == BleApplicationStatus::PersistenceFailure) {
                runtime_faulted = true;
                closeClient();
                return;
            }
            // The normal higher-revision snapshot below carries retirement.
            // Keep the TLS session alive so no concurrent command is lost.
            if (reclaimed != 0) clearRangingIdentityCache();
        }
        pumpScheduledOutput();
    }

    void observe(const ProductionUwbEvent &event) {
        if (migration_v4_boundary_latched ||
            migration_normal_lan_frozen || sticky_migration_boot) {
            return;
        }
        if (!productionUwbDistanceMeasurementValid(event) ||
            event.record_index >= kPersistentRegistrationCapacity) return;
        latest_samples[event.record_index] = event;
        sample_pending[event.record_index] = true;
    }
};

ProductionLanBridge::ProductionLanBridge() : impl_(nullptr) {}

ProductionLanBridge::~ProductionLanBridge() {
    if (impl_ != nullptr) {
        void *const storage = impl_->allocation_base;
        impl_->~Impl();
        CryptoProvider::secureZero(storage, kLanOwnerStorageBytes);
        heap_caps_free(storage);
        impl_ = nullptr;
    }
}

bool ProductionLanBridge::ensureOwner() {
    if (impl_ != nullptr) return true;
    // One stream cadence replaces per-phone timestamps. Keep the measured
    // target layout and the bounded 20 KiB reservation explicit.
    static_assert(sizeof(Impl) == 20344U,
                  "LAN bridge owner size changed");
    static_assert(alignof(Impl) == 8U,
                  "LAN bridge owner alignment changed");
    static_assert(sizeof(Impl) + alignof(Impl) - 1U <= kLanOwnerStorageBytes,
                  "LAN owner must fit its aligned interior view");
    static_assert(sizeof(LanAuxiliaryStorage) == 1728U,
                  "LAN auxiliary measured layout changed");
    static_assert(sizeof(LanAuxiliaryStorage) <= 2048U,
                  "LAN auxiliary storage size changed");
    void *storage = heap_caps_malloc(
        kLanOwnerStorageBytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (storage == nullptr) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] LAN owner allocation failed");
#endif
        return false;
    }
    void *aligned_storage = storage;
    size_t available = kLanOwnerStorageBytes;
    if (std::align(alignof(Impl), sizeof(Impl), aligned_storage, available) == nullptr) {
        CryptoProvider::secureZero(storage, kLanOwnerStorageBytes);
        heap_caps_free(storage);
        return false;
    }
    CryptoProvider::secureZero(storage, kLanOwnerStorageBytes);
    void *queue_storage = heap_caps_aligned_alloc(
        alignof(LanAuxiliaryStorage), sizeof(LanAuxiliaryStorage),
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (queue_storage == nullptr) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] LAN queue allocation failed");
#endif
        CryptoProvider::secureZero(storage, kLanOwnerStorageBytes);
        heap_caps_free(storage);
        return false;
    }
    // Publish only a fully reserved owner. A second-bank allocation failure
    // leaves no partial owner or borrowed transport view for a later retry.
    LanAuxiliaryStorage *const queue = new (queue_storage) LanAuxiliaryStorage();
    Impl *const owner = new (aligned_storage) Impl(*queue);
    owner->tx_buffer = owner->tx_workspace.bytes_;
    owner->tx_capacity = sizeof(owner->tx_workspace.bytes_);
    owner->allocation_base = storage;
    impl_ = owner;
    return true;
}

bool ProductionLanBridge::preflightMaintenanceReceiptRecovery(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    LanReceiptJournalBlobStore &receipt_store,
    const Role1MaintenanceReceiptRecoveryEvidence &evidence
) {
    if (!ensureOwner()) return false;
    if (impl_->receipt_preflight_complete ||
        impl_->receipt_preflight_failed || impl_->server_running ||
        impl_->client_fd >= 0 || impl_->tls != nullptr ||
        impl_->application != nullptr || impl_->pairing_claim != nullptr ||
        impl_->radio_terminator != nullptr) {
        impl_->receipt_preflight_failed = true;
        return false;
    }
    impl_->state = &state;
    impl_->atomic_store = &atomic_store;
    impl_->blob_store = &blob_store;
    impl_->receipt_store = &receipt_store;
    impl_->boot_receipt_recovery_evidence = &evidence;
    const bool recovered = impl_->initializeReceiptState();
    impl_->boot_receipt_recovery_evidence = nullptr;
    impl_->receipt_preflight_complete = recovered;
    impl_->receipt_preflight_failed = !recovered;
    if (!recovered) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] LAN receipt preflight failed");
#endif
        impl_->runtime_faulted = true;
    }
    return recovered;
}

bool ProductionLanBridge::begin(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    LanReceiptJournalBlobStore &receipt_store,
    BoardBleApplication &application,
    PairingClaimController &pairing_claim,
    RangingAuthorizationTerminator &ranging_terminator
) {
    if (impl_ == nullptr || !impl_->receipt_preflight_complete ||
        impl_->receipt_preflight_failed) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] LAN receipt preflight unavailable");
#endif
        return false;
    }
    if (impl_->migration_transport != nullptr &&
        impl_->migration_transport->stickyResumeOnly()) {
        return false;
    }
    impl_->state = &state;
    impl_->atomic_store = &atomic_store;
    impl_->blob_store = &blob_store;
    impl_->receipt_store = &receipt_store;
    impl_->application = &application;
    impl_->pairing_claim = &pairing_claim;
    impl_->radio_terminator = &ranging_terminator;
    impl_->sticky_migration_boot = false;
    // SessionStop originates on BLE, but its success ACK must also purge LAN
    // samples/transitions that were queued before the session was cleared.
    application.setRangingAuthorizationTerminator(*impl_);
    // The receipt WAL was already freshly loaded and reconciled by the
    // boot-only preflight.  Re-read it here to catch physical drift, but a
    // pending admission can no longer be deferred to listener startup.
    if (!impl_->initializeReceiptState()) {
#if defined(RANGELINK_INTEGRATION)
        Serial.println("[RANGELINK][INTEGRATION] LAN receipt reload failed");
#endif
        impl_->runtime_faulted = true;
        return false;
    }
    return impl_->startServer(true);
}

bool ProductionLanBridge::attachWifiPowerPolicy(WifiPowerPolicy &policy) {
    if (impl_ == nullptr) return false;
    impl_->wifi_power_policy = &policy;
    return true;
}

bool ProductionLanBridge::attachControllerRotation(
    ControllerRotationBlobStore &store,
    ControllerRotationRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return impl_ != nullptr && impl_->attachControllerRotationOwner(
        store, record, workspace, workspace_capacity);
}

bool ProductionLanBridge::attachOwnerRecovery(
    OwnerRecoveryBlobStore &store,
    OwnerRecoveryRecord &record,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    return impl_ != nullptr && impl_->attachOwnerRecoveryOwner(
        store, record, workspace, workspace_capacity);
}

bool ProductionLanBridge::attachTlsIdentityRotation(
    TlsIdentityRotationBlobStore &rotation_store,
    TlsIdentityCredentialBlobStore &credential_store,
    TlsIdentityRotationRecord &record,
    uint8_t *rotation_workspace,
    size_t rotation_workspace_capacity
) {
    return impl_ != nullptr && impl_->attachTlsIdentityRotationOwner(
        rotation_store, credential_store, record,
        rotation_workspace, rotation_workspace_capacity);
}

bool ProductionLanBridge::openOwnerRecoveryWindow(
    uint64_t monotonic_ms,
    uint64_t duration_ms
) {
    return impl_ != nullptr && impl_->openPhysicalOwnerRecoveryWindow(
        monotonic_ms, duration_ms);
}

bool ProductionLanBridge::attachRole1MigrationTransport(
    ProductionRole1MigrationLanTransport &transport
) {
    if (transport.state() ==
            Role1MigrationLanTransportState::Uninitialized) {
        const Role1MigrationLanTransportStatus initialized =
            transport.initialize();
        if (initialized !=
                Role1MigrationLanTransportStatus::NeedFramedInput &&
            initialized != Role1MigrationLanTransportStatus::Ok &&
            initialized !=
                Role1MigrationLanTransportStatus::NeedFrozenShutdown) {
            return false;
        }
    }
    if (!ensureOwner()) {
        transport.reportPlatformResourceFailure();
        return false;
    }
    if (!transport.bindBridgeOwnedWorkspace(impl_->tx_workspace)) {
        return false;
    }
    return impl_->attachMigration(transport);
}

bool ProductionLanBridge::attachRole1CutoverParkingIngress(
    Role1CutoverParkingAuthenticatedIngress &ingress
) {
    if (!ensureOwner()) return false;
    return impl_->attachCutoverIngress(ingress);
}

bool ProductionLanBridge::beginStickyRole1Migration(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store
) {
    if (impl_ == nullptr || !impl_->receipt_preflight_complete ||
        impl_->receipt_preflight_failed ||
        impl_->migration_transport == nullptr ||
        impl_->tx_buffer == nullptr ||
        !impl_->migration_transport->stickyResumeOnly()) {
        return false;
    }
    impl_->state = &state;
    impl_->atomic_store = &atomic_store;
    impl_->blob_store = &blob_store;
    impl_->receipt_store = nullptr;
    impl_->application = nullptr;
    impl_->pairing_claim = nullptr;
    impl_->radio_terminator = nullptr;
    impl_->sticky_migration_boot = true;
    impl_->migration_v4_boundary_latched = true;
    impl_->migration_normal_lan_frozen = true;
    return impl_->startServer(false);
}

void ProductionLanBridge::stop() {
    if (impl_ != nullptr) impl_->stopServer();
}

#if defined(RANGELINK_INTEGRATION)
bool ProductionLanBridge::releaseIntegrationWifiSetupResources() {
    if (impl_ == nullptr) return true;
    if (impl_->server_running || impl_->listener_fd >= 0 ||
        impl_->client_fd >= 0 || impl_->tls != nullptr ||
        impl_->migration_transport != nullptr || impl_->cutover_ingress != nullptr ||
        impl_->controller_rotation_store != nullptr ||
        impl_->owner_recovery_store != nullptr ||
        impl_->tls_identity_rotation_store != nullptr ||
        impl_->sticky_migration_boot || impl_->migration_v4_boundary_latched ||
        impl_->cutover_boundary_latched || impl_->receipt_preflight_failed ||
        (impl_->application != nullptr && impl_->radio_terminator == nullptr)) {
        return false;
    }
    // BoardBleApplication otherwise retains a pointer into Impl. Subsequent
    // expire/stop calls during AP setup must target the still-live radio.
    if (impl_->application != nullptr) {
        impl_->application->setRangingAuthorizationTerminator(*impl_->radio_terminator);
    }
    Impl *const idle = impl_;
    void *const storage = idle->allocation_base;
    impl_ = nullptr;
    idle->~Impl();
    CryptoProvider::secureZero(storage, kLanOwnerStorageBytes);
    heap_caps_free(storage);
    return true;
}
#endif

void ProductionLanBridge::loop(
    uint64_t monotonic_ms,
    uint64_t epoch_ms,
    ProductionEpochClock *trusted_clock
) {
    if (impl_ != nullptr) {
        impl_->runLoop(monotonic_ms, epoch_ms, trusted_clock);
        impl_->updatePairingAdvertisement();
    }
}

void ProductionLanBridge::observeUwbEvent(const ProductionUwbEvent &event) {
    if (impl_ != nullptr) impl_->observe(event);
}

bool ProductionLanBridge::running() const {
    return impl_ != nullptr && impl_->server_running;
}

bool ProductionLanBridge::ready() const {
    return impl_ != nullptr && impl_->server_running &&
        (impl_->sticky_migration_boot || impl_->mdns_running);
}

bool ProductionLanBridge::authenticated() const {
    return impl_ != nullptr &&
        impl_->client_phase == ClientPhase::Authenticated;
}

bool ProductionLanBridge::healthy() const {
    return ready() && !impl_->runtime_faulted;
}

bool ProductionLanBridge::faulted() const {
    return impl_ != nullptr && impl_->runtime_faulted;
}

bool ProductionLanBridge::role1MigrationRestartRequested() const {
    return impl_ != nullptr && impl_->migration_transport != nullptr &&
        impl_->migration_transport->restartRequested();
}

bool ProductionLanBridge::controllerRotationRestartRequested() const {
    return impl_ != nullptr &&
        impl_->controller_rotation_restart_requested;
}

bool ProductionLanBridge::ownerRecoveryRestartRequested() const {
    return impl_ != nullptr && impl_->owner_recovery_restart_requested;
}

bool ProductionLanBridge::tlsIdentityRotationRestartRequested() const {
    return impl_ != nullptr &&
        impl_->tls_identity_rotation_restart_requested;
}

bool ProductionLanBridge::ownerRecoveryWindowActive() const {
    return impl_ != nullptr && impl_->owner_recovery_window_active;
}

bool ProductionLanBridge::role1CutoverParkingAuthenticatedBindingLive(
    const Role1MigrationAuthenticatedSessionBinding &binding
) const {
    return impl_ != nullptr && impl_->state != nullptr &&
        impl_->cutover_ingress != nullptr && impl_->tls != nullptr &&
        !impl_->sticky_migration_boot &&
        !impl_->cutover_boundary_latched &&
        !impl_->migration_v4_boundary_latched &&
        !impl_->migration_normal_lan_frozen &&
        (impl_->client_phase == ClientPhase::Authenticated ||
         impl_->client_phase == ClientPhase::MaintenanceAuthenticated) &&
        impl_->tx_length == 0 && !impl_->mandatory_snapshot_pending &&
        !impl_->inbound_frame.receiving() && binding.session_serial != 0 &&
        binding.session_serial == impl_->state->storage_generation &&
        core::fixedBytesEqual(
            binding.board_id, impl_->state->provisioning.board_id) &&
        core::fixedBytesEqual(
            binding.pairing_credential_id,
            impl_->state->pairing.credential_id) &&
        binding.credential_key_id == impl_->state->pairing.key_id &&
        binding.credential_epoch == impl_->state->pairing.epoch &&
        impl_->bindingMatchesLiveMaintenanceOrLegacySession(binding);
}

bool ProductionLanBridge::enterRole1CutoverParkingBoundary(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &campaign_operation_id
) {
    if (!role1CutoverParkingAuthenticatedBindingLive(binding) ||
        core::fixedBytesAreZero(campaign_operation_id)) {
        return false;
    }
    impl_->migration_binding = binding;
    impl_->migration_operation_id = campaign_operation_id;
    impl_->cutover_campaign_operation_id = campaign_operation_id;
    impl_->migration_v4_boundary_latched = true;
    impl_->migration_normal_lan_frozen = true;
    impl_->cutover_boundary_latched = true;
    impl_->cutover_result_fully_written = false;
    impl_->discardTransientTelemetry();
    return true;
}

bool ProductionLanBridge::detachRole1MigrationTransportForCutover() {
    if (impl_ == nullptr || impl_->server_running ||
        impl_->client_fd >= 0 || impl_->tls != nullptr ||
        !impl_->cutover_boundary_latched ||
        !impl_->migration_v4_boundary_latched ||
        !impl_->migration_normal_lan_frozen ||
        impl_->migration_transport == nullptr) {
        return false;
    }
    impl_->migration_transport = nullptr;
    return true;
}

bool ProductionLanBridge::releaseRole1CutoverParkingResources() {
    if (impl_ == nullptr || impl_->server_running ||
        impl_->client_fd >= 0 || impl_->tls != nullptr ||
        impl_->migration_transport != nullptr ||
        !impl_->cutover_boundary_latched) {
        return false;
    }
    Impl *const doomed = impl_;
    void *const storage = doomed->allocation_base;
    impl_ = nullptr;
    doomed->~Impl();
    CryptoProvider::secureZero(storage, kLanOwnerStorageBytes);
    heap_caps_free(storage);
    return true;
}

bool ProductionLanBridge::role1MigrationNormalAuthenticatedBindingLive(
    const Role1MigrationAuthenticatedSessionBinding &binding
) const {
    return impl_ != nullptr && impl_->state != nullptr &&
        impl_->migration_transport != nullptr && impl_->tls != nullptr &&
        !impl_->sticky_migration_boot &&
        !impl_->migration_v4_boundary_latched &&
        !impl_->migration_normal_lan_frozen &&
        (impl_->client_phase == ClientPhase::Authenticated ||
         impl_->client_phase == ClientPhase::MaintenanceAuthenticated) &&
        impl_->tx_length == 0 && !impl_->mandatory_snapshot_pending &&
        !impl_->inbound_frame.receiving() &&
        impl_->state->storage_generation < UINT64_MAX &&
        binding.session_serial == impl_->state->storage_generation + 1U &&
        core::fixedBytesEqual(binding.board_id,
                              impl_->state->provisioning.board_id) &&
        core::fixedBytesEqual(binding.pairing_credential_id,
                              impl_->state->pairing.credential_id) &&
        binding.credential_key_id == impl_->state->pairing.key_id &&
        binding.credential_epoch == impl_->state->pairing.epoch &&
        impl_->bindingMatchesLiveMaintenanceOrLegacySession(binding);
}

bool ProductionLanBridge::enterRole1MigrationV4ReservationBoundary(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id
) {
    if (impl_ == nullptr || impl_->migration_transport == nullptr ||
        impl_->tls == nullptr || impl_->tx_length != 0 ||
        impl_->inbound_frame.receiving() ||
        impl_->sticky_migration_boot ||
        (impl_->client_phase != ClientPhase::Authenticated &&
         impl_->client_phase != ClientPhase::MaintenanceAuthenticated) ||
        core::fixedBytesAreZero(operation_id) ||
        !core::fixedBytesEqual(binding.board_id,
                               impl_->state->provisioning.board_id) ||
        !core::fixedBytesEqual(binding.pairing_credential_id,
                               impl_->state->pairing.credential_id) ||
        binding.credential_key_id != impl_->state->pairing.key_id ||
        binding.credential_epoch != impl_->state->pairing.epoch ||
        !impl_->bindingMatchesLiveMaintenanceOrLegacySession(binding) ||
        impl_->migration_v4_boundary_latched) {
        return false;
    }
    impl_->migration_binding = binding;
    impl_->migration_operation_id = operation_id;
    impl_->migration_v4_boundary_latched = true;
    return true;
}

bool ProductionLanBridge::bindStickyRole1MigrationSession(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id
) {
    if (impl_ == nullptr || impl_->state == nullptr ||
        impl_->migration_transport == nullptr || impl_->tls == nullptr ||
        !impl_->sticky_migration_boot ||
        impl_->client_phase != ClientPhase::AwaitingAuthentication ||
        !impl_->migration_v4_boundary_latched ||
        !impl_->migration_normal_lan_frozen ||
        impl_->tx_length != 0 || impl_->inbound_frame.receiving() ||
        binding.session_serial == 0 ||
        core::fixedBytesAreZero(operation_id) ||
        impl_->migration_binding.session_serial != 0 ||
        !core::fixedBytesAreZero(impl_->migration_operation_id) ||
        !core::fixedBytesEqual(binding.board_id,
                               impl_->state->provisioning.board_id) ||
        !core::fixedBytesEqual(binding.pairing_credential_id,
                               impl_->state->pairing.credential_id) ||
        binding.credential_key_id != impl_->state->pairing.key_id ||
        binding.credential_epoch != impl_->state->pairing.epoch ||
        !core::fixedBytesEqual(binding.session_nonce,
                               impl_->active_session_nonce)) {
        return false;
    }
    impl_->migration_binding = binding;
    impl_->migration_operation_id = operation_id;
    return true;
}

bool ProductionLanBridge::freezeRole1MigrationNormalLanWriter(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id
) {
    if (!revalidateRole1MigrationLanSession(binding, operation_id)) {
        return false;
    }
    impl_->migration_normal_lan_frozen = true;
    impl_->discardTransientTelemetry();
    return true;
}

bool ProductionLanBridge::revalidateRole1MigrationLanSession(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id
) const {
    return impl_ != nullptr && impl_->tls != nullptr &&
        impl_->migration_v4_boundary_latched &&
        (impl_->client_phase == ClientPhase::Authenticated ||
         impl_->client_phase == ClientPhase::Migration ||
         (impl_->sticky_migration_boot &&
          impl_->client_phase == ClientPhase::AwaitingAuthentication)) &&
        migrationBindingEqual(impl_->migration_binding, binding) &&
        core::fixedBytesEqual(impl_->migration_operation_id, operation_id);
}

void ProductionLanBridge::finishRole1MigrationLanSession(
    const core::RequestId &operation_id,
    bool keep_frozen
) {
    if (impl_ == nullptr ||
        !core::fixedBytesEqual(
            impl_->migration_operation_id, operation_id)) {
        return;
    }
    if (keep_frozen) {
        impl_->migration_normal_lan_frozen = true;
        impl_->discardTransientTelemetry();
        return;
    }
    impl_->migration_v4_boundary_latched = false;
    impl_->migration_normal_lan_frozen = false;
    CryptoProvider::secureZero(&impl_->migration_binding,
                               sizeof(impl_->migration_binding));
    core::clearFixedBytes(impl_->migration_operation_id);
}

} // namespace production
} // namespace rangelink

#endif
