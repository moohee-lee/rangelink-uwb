#include "rangelink_production/role1_migration_transport_service.h"

#if !defined(RANGELINK_PRODUCTION) || \
    !defined(RANGELINK_OTA_IMAGE_ROLE) || \
    RANGELINK_OTA_IMAGE_ROLE == 1

#include <limits.h>
#include <new>
#include <string.h>
#include <type_traits>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr || length == 0) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

bool bytesEqual(
    const uint8_t *left,
    const uint8_t *right,
    size_t length
) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, length);
}

bool requestIdEqual(
    const core::RequestId &left,
    const core::RequestId &right
) {
    return core::fixedBytesEqual(left, right);
}

bool bindingEqual(
    const Role1MigrationAuthenticatedSessionBinding &left,
    const Role1MigrationAuthenticatedSessionBinding &right
) {
    return core::fixedBytesEqual(left.board_id, right.board_id) &&
        core::fixedBytesEqual(
            left.pairing_credential_id,
            right.pairing_credential_id) &&
        left.credential_key_id == right.credential_key_id &&
        left.credential_epoch == right.credential_epoch &&
        left.session_serial == right.session_serial &&
        core::fixedBytesEqual(left.session_nonce, right.session_nonce);
}

bool hashManifest(
    const uint8_t encoded[kOtaManifestV2Bytes],
    uint8_t output[32]
) {
    if (encoded == nullptr || output == nullptr) return false;
    const ByteSpan span = {encoded, kOtaManifestV2Bytes};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

bool memoryRangesOverlap(
    const void *left,
    size_t left_length,
    const void *right,
    size_t right_length
) {
    if (left == nullptr || right == nullptr || left_length == 0U ||
        right_length == 0U) {
        return false;
    }
    const uintptr_t left_begin = reinterpret_cast<uintptr_t>(left);
    const uintptr_t right_begin = reinterpret_cast<uintptr_t>(right);
    if (left_begin > UINTPTR_MAX - left_length ||
        right_begin > UINTPTR_MAX - right_length) {
        return true;
    }
    return left_begin < right_begin + right_length &&
        right_begin < left_begin + left_length;
}

struct Role1MigrationInitialOpenWorkingSet final {
    LanEnvelope envelope;
    LanMigrationOpenRequest request;
    Role1MigrationInitialOpenObservation observation;
    Role1MigrationTransportPreparation preparation;
    Role1MigrationTransportPreFreezeIntent intent;
    Role1MigrationTransportAttemptAdmission admission;
    OtaManifestV2 manifest;
    VerifiedOtaManifestEvidence verified;
    uint8_t manifest_digest[32];
};

static_assert(std::is_trivially_destructible<
                  Role1MigrationInitialOpenWorkingSet>::value,
              "wire-borrowed initial-open evidence must be trivially wiped");
static_assert(sizeof(Role1MigrationInitialOpenWorkingSet) <=
                  kRole1MigrationExactWriteMaximumWireBytes,
              "initial-open working set must fit the exclusive wire arena");

struct Role1MigrationInitialOpenWorkingLease final {
    Role1MigrationInitialOpenWorkingSet *working;
    uint8_t *wire;
    size_t capacity;
    bool *active;

    ~Role1MigrationInitialOpenWorkingLease() {
        if (working != nullptr) working->~Role1MigrationInitialOpenWorkingSet();
        if (wire != nullptr && capacity != 0U) {
            CryptoProvider::secureZero(wire, capacity);
        }
        if (active != nullptr) *active = false;
        working = nullptr;
        wire = nullptr;
        capacity = 0;
        active = nullptr;
    }
};

bool buildPreFreezeIntent(
    const Role1MigrationInitialOpenObservation &observation,
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    const uint8_t manifest_digest[32],
    Role1MaintenanceIngressPlane ingress_plane,
    Role1MigrationTransportPreFreezeIntent &intent
) {
    CryptoProvider::secureZero(&intent, sizeof(intent));
    if (manifest_digest == nullptr) return false;
    intent.expected_frozen_campaign.board_id = observation.binding.board_id;
    intent.expected_frozen_campaign.board_epoch = observation.board_epoch;
    intent.expected_frozen_campaign.pairing_credential_id =
        observation.binding.pairing_credential_id;
    intent.expected_frozen_campaign.credential_key_id =
        observation.binding.credential_key_id;
    intent.expected_frozen_campaign.credential_generation =
        observation.pairing_credential_generation;
    intent.expected_frozen_campaign.credential_epoch =
        observation.binding.credential_epoch;
    intent.expected_frozen_campaign.frozen_v4_generation =
        observation.expected_frozen_v4_generation;
    memcpy(intent.expected_frozen_campaign.frozen_v4_digest,
           observation.expected_frozen_v4_digest,
           sizeof(intent.expected_frozen_campaign.frozen_v4_digest));
    memcpy(intent.expected_frozen_campaign.signed_manifest_digest,
           manifest_digest,
           sizeof(intent.expected_frozen_campaign.signed_manifest_digest));
    intent.expected_frozen_campaign.root_campaign_operation_id =
        request.campaign_operation_id;
    intent.ingress_plane = ingress_plane;
    intent.expected_old_v4_generation = observation.v4_generation;
    memcpy(intent.expected_old_v4_digest, observation.v4_digest,
           sizeof(intent.expected_old_v4_digest));
    intent.initial_attempt_operation_id = envelope.message_id;
    intent.initial_session_serial = observation.binding.session_serial;
    intent.frozen_v4_receive_floor = observation.receive_floor;
    intent.migration_open_sequence = envelope.sequence;
    intent.reserved_transmit_begin = observation.next_transmit_sequence;
    intent.reserved_transmit_end = observation.reserved_transmit_end;
    return true;
}

class DisconnectWriteIo final : public Role1MigrationTlsExactWriteIo {
public:
    Role1MigrationTlsWriteResult writeRole1MigrationWireBytes(
        const uint8_t *, size_t
    ) override {
        return {Role1MigrationTlsWriteDisposition::Eof, 0};
    }
};

class DisconnectCloseIo final : public Role1MigrationTlsReciprocalCloseIo {
public:
    Role1MigrationTlsCloseDisposition
    continueRole1MigrationReciprocalClose() override {
        return Role1MigrationTlsCloseDisposition::Eof;
    }
};

} // namespace

ProductionRole1MigrationRuntimePort::ProductionRole1MigrationRuntimePort(
    ProductionRole1MigrationRuntimeFacade &runtime
) : runtime_(runtime) {}

Role1MigrationTransportWireWorkspace::
Role1MigrationTransportWireWorkspace() : bytes_{} {}

Role1MigrationTransportWireWorkspace::
~Role1MigrationTransportWireWorkspace() {
    CryptoProvider::secureZero(bytes_, sizeof(bytes_));
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimePort::openAuthenticated(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id,
    const uint8_t *encoded_signed_manifest,
    size_t encoded_signed_manifest_length,
    uint64_t now_ms
) {
    return runtime_.openAuthenticated(
        binding, operation_id, encoded_signed_manifest,
        encoded_signed_manifest_length, now_ms);
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimePort::receiveAuthenticatedBytes(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const uint8_t *bytes,
    size_t length,
    uint64_t now_ms,
    size_t &consumed
) {
    return runtime_.receiveAuthenticatedBytes(
        binding, bytes, length, now_ms, consumed);
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimePort::disconnectAuthenticated(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    uint64_t now_ms
) {
    return runtime_.disconnectAuthenticated(binding, now_ms);
}

Role1MigrationRuntimeStatus ProductionRole1MigrationRuntimePort::tick(
    uint64_t now_ms
) {
    return runtime_.tick(now_ms);
}

Role1MigrationRuntimeState
ProductionRole1MigrationRuntimePort::state() const {
    return runtime_.state();
}

bool ProductionRole1MigrationRuntimePort::
recoveryRestartRequired() const {
    return runtime_.recoveryRestartRequired();
}

bool ProductionRole1MigrationRuntimePort::terminalResult(
    Role1MigrationTerminalResult &output
) const {
    return runtime_.terminalResult(output);
}

ProductionRole1MigrationTransportService::
ProductionRole1MigrationTransportService(
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportJournalBlobStore &journal_store,
    Role1MigrationTransportRuntimePort &runtime,
    Role1MigrationTransportServicePlatformOps &platform
) : journal_(journal), journal_store_(journal_store), runtime_(runtime),
    platform_(platform), record_{}, boot_decision_{}, binding_{},
    inbound_message_id_{}, last_outbound_message_id_{},
    resume_challenge_nonce_{}, board_revision_(0),
    pairing_credential_generation_(0), transfer_required_(false),
    terminal_restart_permitted_(false),
    recovery_restart_required_(false), terminal_result_{},
    terminal_result_valid_(false), active_pump_(nullptr),
    active_write_kind_(Role1MigrationExactWriteKind::None),
    wire_(nullptr), wire_capacity_(0),
    wire_length_(0), wire_working_set_active_(false),
    state_(Role1MigrationTransportServiceState::Uninitialized),
    status_(Role1MigrationTransportServiceStatus::Ok),
    last_journal_status_(Role1MigrationTransportStatus::NotLoaded),
    last_lan_status_(LanStatus::Ok) {}

ProductionRole1MigrationTransportService::
~ProductionRole1MigrationTransportService() {
    clearWire();
    clearSession();
    CryptoProvider::secureZero(&record_, sizeof(record_));
    CryptoProvider::secureZero(&boot_decision_, sizeof(boot_decision_));
}

bool ProductionRole1MigrationTransportService::bindWireWorkspace(
    Role1MigrationTransportWireWorkspace &wire_workspace
) {
    if (wire_ != nullptr || wire_capacity_ != 0 || wire_length_ != 0 ||
        wire_working_set_active_ ||
        active_pump_ != nullptr) {
        return false;
    }
    wire_ = wire_workspace.bytes_;
    wire_capacity_ = sizeof(wire_workspace.bytes_);
    CryptoProvider::secureZero(wire_, wire_capacity_);
    return true;
}

bool ProductionRole1MigrationTransportService::bindingStructurallyValid(
    const Role1MigrationAuthenticatedSessionBinding &binding
) const {
    return !core::fixedBytesAreZero(binding.board_id) &&
        !core::fixedBytesAreZero(binding.pairing_credential_id) &&
        binding.credential_key_id != 0 &&
        binding.credential_epoch != 0 &&
        binding.session_serial != 0 &&
        binding.session_serial != UINT64_MAX &&
        !core::fixedBytesAreZero(binding.session_nonce);
}

bool ProductionRole1MigrationTransportService::envelopeMatchesBinding(
    const LanEnvelope &envelope,
    const Role1MigrationAuthenticatedSessionBinding &binding
) const {
    return core::fixedBytesEqual(envelope.board_id, binding.board_id) &&
        core::fixedBytesEqual(
            envelope.pairing_credential_id,
            binding.pairing_credential_id) &&
        envelope.key_id == binding.credential_key_id &&
        envelope.epoch == binding.credential_epoch &&
        core::fixedBytesEqual(
            envelope.session_nonce,
            binding.session_nonce);
}

bool ProductionRole1MigrationTransportService::initialObservationValid(
    const Role1MigrationInitialOpenObservation &observation,
    const LanEnvelope &envelope,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    Role1MaintenanceIngressPlane ingress_plane
) const {
    const bool known_ingress_plane =
        ingress_plane ==
            Role1MaintenanceIngressPlane::LegacyApplicationSession ||
        ingress_plane ==
            Role1MaintenanceIngressPlane::DirectMaintenanceSession;
    return known_ingress_plane &&
        bindingEqual(observation.binding, binding) &&
        envelopeMatchesBinding(envelope, observation.binding) &&
        observation.board_epoch != 0 &&
        observation.board_epoch != UINT64_MAX &&
        observation.pairing_credential_generation != 0 &&
        observation.pairing_credential_generation != UINT64_MAX &&
        observation.board_revision != 0 &&
        observation.v4_generation != 0 &&
        observation.v4_generation != UINT64_MAX &&
        bytesNonzero(observation.v4_digest,
                     sizeof(observation.v4_digest)) &&
        observation.expected_frozen_v4_generation ==
            observation.v4_generation + 1U &&
        bytesNonzero(observation.expected_frozen_v4_digest,
                     sizeof(observation.expected_frozen_v4_digest)) &&
        !bytesEqual(observation.expected_frozen_v4_digest,
                    observation.v4_digest,
                    sizeof(observation.v4_digest)) &&
        (ingress_plane ==
             Role1MaintenanceIngressPlane::DirectMaintenanceSession ||
         observation.receive_floor == envelope.sequence) &&
        observation.receive_floor != 0 &&
        observation.receive_floor < UINT64_MAX - 1U &&
        observation.next_transmit_sequence != 0 &&
        observation.next_transmit_sequence <= UINT64_MAX -
            kRole1MigrationTransportRequiredTransmitReservation &&
        observation.reserved_transmit_end ==
            observation.next_transmit_sequence +
                kRole1MigrationTransportRequiredTransmitReservation &&
        core::fixedBytesEqual(
            observation.verification_context.base.board_id,
            binding.board_id);
}

bool ProductionRole1MigrationTransportService::preparationValid(
    const Role1MigrationTransportPreparation &preparation,
    const Role1MigrationInitialOpenObservation &observation,
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    const uint8_t manifest_digest[32]
) const {
    if (manifest_digest == nullptr ||
        preparation.reserved_transmit_begin >
            UINT64_MAX -
                kRole1MigrationTransportRequiredTransmitReservation) {
        return false;
    }
    const Role1MigrationTransportCampaignBinding &campaign =
        preparation.campaign;
    return preparation.ingress_plane == record_.ingress_plane &&
        core::fixedBytesEqual(campaign.board_id, binding_.board_id) &&
        campaign.board_epoch == observation.board_epoch &&
        core::fixedBytesEqual(
            campaign.pairing_credential_id,
            binding_.pairing_credential_id) &&
        campaign.credential_key_id == binding_.credential_key_id &&
        campaign.credential_generation ==
            observation.pairing_credential_generation &&
        campaign.credential_epoch == binding_.credential_epoch &&
        campaign.frozen_v4_generation ==
            observation.expected_frozen_v4_generation &&
        bytesNonzero(campaign.frozen_v4_digest,
                     sizeof(campaign.frozen_v4_digest)) &&
        bytesEqual(campaign.frozen_v4_digest,
                    observation.expected_frozen_v4_digest,
                    sizeof(campaign.frozen_v4_digest)) &&
        bytesEqual(campaign.signed_manifest_digest,
                   manifest_digest,
                   sizeof(campaign.signed_manifest_digest)) &&
        requestIdEqual(
            campaign.root_campaign_operation_id,
            request.campaign_operation_id) &&
        requestIdEqual(
            preparation.initial_attempt_operation_id,
            envelope.message_id) &&
        preparation.initial_session_serial == binding_.session_serial &&
        preparation.frozen_v4_receive_floor ==
            observation.receive_floor &&
        preparation.migration_open_sequence == envelope.sequence &&
        preparation.reserved_transmit_begin ==
            observation.next_transmit_sequence &&
        preparation.reserved_transmit_end ==
            observation.reserved_transmit_end;
}

bool ProductionRole1MigrationTransportService::resumeObservationValid(
    const Role1MigrationStickyResumeObservation &observation,
    const LanEnvelope &envelope
) const {
    const Role1MigrationTransportCampaignBinding &campaign = record_.campaign;
    return bindingStructurallyValid(observation.binding) &&
        envelopeMatchesBinding(envelope, observation.binding) &&
        core::fixedBytesEqual(
            observation.binding.board_id,
            campaign.board_id) &&
        core::fixedBytesEqual(
            observation.binding.pairing_credential_id,
            campaign.pairing_credential_id) &&
        observation.binding.credential_key_id ==
            campaign.credential_key_id &&
        observation.binding.credential_epoch ==
            campaign.credential_epoch &&
        observation.binding.session_serial > record_.session_serial &&
        observation.binding.session_serial != UINT64_MAX &&
        observation.board_revision != 0 &&
        observation.pairing_credential_generation ==
            campaign.credential_generation;
}

bool ProductionRole1MigrationTransportService::terminalResultValid(
    const Role1MigrationTerminalResult &result
) const {
    if (result.status != Role1MigrationRuntimeStatus::Completed ||
        !requestIdEqual(result.operation_id,
                        record_.attempt_operation_id) ||
        result.expected_image_bytes == 0 ||
        result.expected_image_bytes > kRole1MigrationMaximumImageBytes) {
        return false;
    }
    const bool streamed = result.completion_provenance ==
        Role1MigrationCompletionProvenance::Streamed;
    const bool full_readback = result.completion_provenance ==
        Role1MigrationCompletionProvenance::FullReadbackRecovery;
    const bool previous = result.completion_provenance ==
        Role1MigrationCompletionProvenance::PreviouslyCompleted;
    return (streamed || full_readback || previous) &&
        result.recovered_from_full_readback == full_readback &&
        ((streamed && result.received_image_bytes ==
                         result.expected_image_bytes) ||
         ((full_readback || previous) &&
          result.received_image_bytes == 0));
}

bool ProductionRole1MigrationTransportService::outboundEnvelopeValid(
    const LanOutboundEnvelope &envelope,
    LanMessageType expected_type,
    const core::RequestId &correlation,
    uint64_t sequence
) const {
    return envelope.type == expected_type &&
        !core::fixedBytesAreZero(envelope.message_id) &&
        envelope.has_correlation_id &&
        requestIdEqual(envelope.correlation_id, correlation) &&
        core::fixedBytesEqual(envelope.board_id, binding_.board_id) &&
        core::fixedBytesEqual(
            envelope.pairing_credential_id,
            binding_.pairing_credential_id) &&
        envelope.key_id == binding_.credential_key_id &&
        envelope.epoch == binding_.credential_epoch &&
        envelope.sequence == sequence && sequence != 0 &&
        core::fixedBytesEqual(
            envelope.session_nonce,
            binding_.session_nonce) &&
        envelope.sent_at_ms != 0 &&
        envelope.expires_at_ms > envelope.sent_at_ms;
}

bool ProductionRole1MigrationTransportService::parsedOutboundMatches(
    const uint8_t *json,
    size_t length,
    const LanOutboundEnvelope &expected
) const {
    LanEnvelope parsed = {};
    return parseLanEnvelope(json, length, parsed) == LanStatus::Ok &&
        validateLanSecretFieldPlacement(parsed) == LanStatus::Ok &&
        parsed.protocol_major == 2 && parsed.protocol_minor == 0 &&
        parsed.type == expected.type &&
        requestIdEqual(parsed.message_id, expected.message_id) &&
        parsed.has_correlation_id == expected.has_correlation_id &&
        (!parsed.has_correlation_id || requestIdEqual(
            parsed.correlation_id, expected.correlation_id)) &&
        core::fixedBytesEqual(parsed.board_id, expected.board_id) &&
        core::fixedBytesEqual(
            parsed.pairing_credential_id,
            expected.pairing_credential_id) &&
        parsed.key_id == expected.key_id &&
        parsed.epoch == expected.epoch &&
        parsed.sequence == expected.sequence &&
        core::fixedBytesEqual(
            parsed.session_nonce,
            expected.session_nonce) &&
        parsed.sent_at_ms == expected.sent_at_ms &&
        parsed.expires_at_ms == expected.expires_at_ms;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::initializeFromJournal() {
    if (state_ != Role1MigrationTransportServiceState::Uninitialized) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    last_journal_status_ = journal_.load(
        journal_store_, record_, boot_decision_);
    if (last_journal_status_ == Role1MigrationTransportStatus::Empty) {
        state_ = Role1MigrationTransportServiceState::InitialOpenAllowed;
        status_ = Role1MigrationTransportServiceStatus::Ok;
        return status_;
    }
    if (last_journal_status_ ==
            Role1MigrationTransportStatus::Quarantined ||
        boot_decision_.mode ==
            Role1MigrationTransportBootMode::Quarantined) {
        state_ = Role1MigrationTransportServiceState::Faulted;
        status_ = Role1MigrationTransportServiceStatus::Quarantined;
        return status_;
    }
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
        state_ = Role1MigrationTransportServiceState::Faulted;
        status_ = Role1MigrationTransportServiceStatus::JournalFailure;
        return status_;
    }

    if (record_.stage ==
            Role1MigrationTransportStage::PreFreezeIntent) {
        Role1MigrationTransportPreFreezeIntent intent = {};
        Role1MigrationTransportPreparation preparation = {};
        Role1MigrationTransportAttemptAdmission admission = {};
        last_journal_status_ = journal_.currentPreFreezeIntent(intent);
        const bool recovered = last_journal_status_ ==
                Role1MigrationTransportStatus::Ok &&
            platform_.recoverPreFreezeIntent(intent, preparation);
        if (!recovered) {
            CryptoProvider::secureZero(&intent, sizeof(intent));
            CryptoProvider::secureZero(&preparation, sizeof(preparation));
            CryptoProvider::secureZero(&admission, sizeof(admission));
            recovery_restart_required_ = true;
            state_ = Role1MigrationTransportServiceState::Faulted;
            status_ = Role1MigrationTransportServiceStatus::
                ReservationRejected;
            return status_;
        }
        last_journal_status_ = journal_.finalizePreparedCampaign(
            journal_store_, intent, preparation, record_, admission);
        CryptoProvider::secureZero(&intent, sizeof(intent));
        CryptoProvider::secureZero(&preparation, sizeof(preparation));
        CryptoProvider::secureZero(&admission, sizeof(admission));
        if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
            recovery_restart_required_ = true;
            state_ = Role1MigrationTransportServiceState::Faulted;
            status_ = Role1MigrationTransportServiceStatus::JournalFailure;
            return status_;
        }
        boot_decision_ = journal_.bootDecision();
    }

    last_journal_status_ = journal_.recoverAfterBoot(
        journal_store_, record_, boot_decision_);
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
        state_ = Role1MigrationTransportServiceState::Faulted;
        status_ = last_journal_status_ ==
                Role1MigrationTransportStatus::Quarantined
            ? Role1MigrationTransportServiceStatus::Quarantined
            : Role1MigrationTransportServiceStatus::JournalFailure;
        return status_;
    }
    if (record_.stage == Role1MigrationTransportStage::Consumed) {
        state_ = Role1MigrationTransportServiceState::Reconciled;
        status_ = Role1MigrationTransportServiceStatus::Ok;
        return status_;
    }
    if (record_.transport_progress ==
            Role1MigrationTransportProgress::TerminalDelivered &&
        record_.stage == Role1MigrationTransportStage::Completed) {
        state_ = Role1MigrationTransportServiceState::KeepFrozenHandoff;
        status_ = Role1MigrationTransportServiceStatus::KeepFrozen;
        return status_;
    }
    state_ = Role1MigrationTransportServiceState::StickyResumeRequired;
    status_ = Role1MigrationTransportServiceStatus::Ok;
    return status_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::
preflightAuthenticatedInitialOpen(
    const uint8_t *json,
    size_t json_length,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    uint64_t now_monotonic_ms,
    uint64_t now_epoch_ms,
    Role1MaintenanceIngressPlane ingress_plane
) {
    if (state_ != Role1MigrationTransportServiceState::InitialOpenAllowed ||
        wire_ == nullptr ||
        wire_capacity_ < sizeof(Role1MigrationInitialOpenWorkingSet) ||
        wire_length_ != 0 || wire_working_set_active_ ||
        active_pump_ != nullptr ||
        reinterpret_cast<uintptr_t>(wire_) %
                alignof(Role1MigrationInitialOpenWorkingSet) != 0U) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    const bool input_overlaps_wire = memoryRangesOverlap(
        json, json_length, wire_, wire_capacity_);
    if (json == nullptr || json_length == 0 ||
        json_length > kLanMaximumMessageBytes || now_monotonic_ms == 0 ||
        now_epoch_ms == 0 || !bindingStructurallyValid(binding) ||
        input_overlaps_wire) {
        if (input_overlaps_wire) clearWire();
        status_ = Role1MigrationTransportServiceStatus::InvalidArgument;
        return status_;
    }

    clearWire();
    wire_working_set_active_ = true;
    Role1MigrationInitialOpenWorkingSet *const working =
        new (static_cast<void *>(wire_))
            Role1MigrationInitialOpenWorkingSet{};
    Role1MigrationInitialOpenWorkingLease working_lease{
        working, wire_, wire_capacity_, &wire_working_set_active_};
    LanEnvelope &envelope = working->envelope;
    LanMigrationOpenRequest &request = working->request;
    Role1MigrationInitialOpenObservation &observation =
        working->observation;
    OtaManifestV2 &manifest = working->manifest;
    VerifiedOtaManifestEvidence &verified = working->verified;
    uint8_t *const manifest_digest = working->manifest_digest;

    last_lan_status_ = parseLanEnvelope(json, json_length, envelope);
    if (last_lan_status_ != LanStatus::Ok ||
        (last_lan_status_ = validateLanSecretFieldPlacement(envelope)) !=
            LanStatus::Ok ||
        (last_lan_status_ = validateLanFreshness(
             envelope, now_epoch_ms)) != LanStatus::Ok ||
        !envelopeMatchesBinding(envelope, binding) ||
        (last_lan_status_ = parseMigrationOpenRequest(
             envelope, request)) != LanStatus::Ok) {
        status_ = Role1MigrationTransportServiceStatus::LanRejected;
        return status_;
    }
    if (!platform_.observeInitialOpenReadOnly(
            envelope, request, binding, ingress_plane, observation) ||
        !initialObservationValid(
            observation, envelope, binding, ingress_plane)) {
        status_ =
            Role1MigrationTransportServiceStatus::FrozenObservationRejected;
        return status_;
    }
    if (decodeOtaManifestV2(
            request.signed_manifest, sizeof(request.signed_manifest),
            manifest) != OtaStatus::Ok ||
        manifest.image_role != OtaImageRole::V5RescueMigrator ||
        !manifest.production_profile || manifest.image_size == 0 ||
        manifest.image_size > kRole1MigrationMaximumImageBytes ||
        makeVerifiedOtaManifestV2Evidence(
            manifest, observation.verification_context, verified) !=
            OtaStatus::Ok ||
        !hashManifest(request.signed_manifest, manifest_digest)) {
        status_ = Role1MigrationTransportServiceStatus::ManifestRejected;
        return status_;
    }
    status_ = Role1MigrationTransportServiceStatus::Ok;
    return status_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::acceptAuthenticatedInitialOpen(
    const uint8_t *json,
    size_t json_length,
    const Role1MigrationAuthenticatedSessionBinding &binding,
    uint64_t now_monotonic_ms,
    uint64_t now_epoch_ms,
    Role1MaintenanceIngressPlane ingress_plane
) {
    if (state_ != Role1MigrationTransportServiceState::InitialOpenAllowed ||
        wire_ == nullptr ||
        wire_capacity_ < sizeof(Role1MigrationInitialOpenWorkingSet) ||
        wire_length_ != 0 || wire_working_set_active_ ||
        active_pump_ != nullptr ||
        reinterpret_cast<uintptr_t>(wire_) %
                alignof(Role1MigrationInitialOpenWorkingSet) != 0U) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    const bool input_overlaps_wire = memoryRangesOverlap(
        json, json_length, wire_, wire_capacity_);
    if (json == nullptr || json_length == 0 ||
        json_length > kLanMaximumMessageBytes || now_monotonic_ms == 0 ||
        now_epoch_ms == 0 || !bindingStructurallyValid(binding) ||
        input_overlaps_wire) {
        if (input_overlaps_wire) clearWire();
        status_ = Role1MigrationTransportServiceStatus::InvalidArgument;
        return status_;
    }

    clearWire();
    wire_working_set_active_ = true;
    Role1MigrationInitialOpenWorkingSet *const working =
        new (static_cast<void *>(wire_))
            Role1MigrationInitialOpenWorkingSet{};
    Role1MigrationInitialOpenWorkingLease working_lease{
        working, wire_, wire_capacity_, &wire_working_set_active_};
    LanEnvelope &envelope = working->envelope;
    LanMigrationOpenRequest &request = working->request;
    Role1MigrationInitialOpenObservation &observation = working->observation;
    Role1MigrationTransportPreparation &preparation = working->preparation;
    Role1MigrationTransportPreFreezeIntent &intent = working->intent;
    Role1MigrationTransportAttemptAdmission &admission = working->admission;
    OtaManifestV2 &manifest = working->manifest;
    VerifiedOtaManifestEvidence &verified = working->verified;
    uint8_t *const manifest_digest = working->manifest_digest;

    last_lan_status_ = parseLanEnvelope(json, json_length, envelope);
    if (last_lan_status_ != LanStatus::Ok ||
        (last_lan_status_ = validateLanSecretFieldPlacement(envelope)) !=
            LanStatus::Ok ||
        (last_lan_status_ = validateLanFreshness(
             envelope, now_epoch_ms)) != LanStatus::Ok ||
        !envelopeMatchesBinding(envelope, binding) ||
        (last_lan_status_ = parseMigrationOpenRequest(
             envelope, request)) != LanStatus::Ok) {
        status_ = Role1MigrationTransportServiceStatus::LanRejected;
        return status_;
    }

    if (!platform_.observeInitialOpenReadOnly(
            envelope, request, binding, ingress_plane, observation) ||
        !initialObservationValid(
            observation, envelope, binding, ingress_plane)) {
        status_ =
            Role1MigrationTransportServiceStatus::FrozenObservationRejected;
        return status_;
    }

    // Security-critical ordering: every manifest property and signature is
    // checked against the current read-only v4 policy, then the exact
    // pre-freeze intent is made durable, before reserveInitialOpen may mutate
    // v4.  This makes every old-root/new-root power cut boot-recoverable
    // without reopening normal writers.
    if (decodeOtaManifestV2(
            request.signed_manifest, sizeof(request.signed_manifest),
            manifest) != OtaStatus::Ok ||
        manifest.image_role != OtaImageRole::V5RescueMigrator ||
        !manifest.production_profile || manifest.image_size == 0 ||
        manifest.image_size > kRole1MigrationMaximumImageBytes ||
        makeVerifiedOtaManifestV2Evidence(
            manifest, observation.verification_context, verified) !=
            OtaStatus::Ok ||
        !hashManifest(request.signed_manifest, manifest_digest)) {
        status_ = Role1MigrationTransportServiceStatus::ManifestRejected;
        return status_;
    }

    if (!buildPreFreezeIntent(
            observation, envelope, request, manifest_digest,
            ingress_plane, intent)) {
        status_ = Role1MigrationTransportServiceStatus::
            FrozenObservationRejected;
        return status_;
    }
    binding_ = binding;
    last_journal_status_ = journal_.preparePreFreezeIntent(
        journal_store_, intent, record_);
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
        // The first A/B intent write may have become durable even when its
        // readback failed. Never return to normal-open in this boot.
        recovery_restart_required_ = true;
        clearSession();
        state_ = Role1MigrationTransportServiceState::Faulted;
        status_ = Role1MigrationTransportServiceStatus::JournalFailure;
        return status_;
    }
    if (!platform_.reserveInitialOpen(
            envelope, request, manifest_digest, observation,
            kRole1MigrationTransportRequiredTransmitReservation,
            ingress_plane,
            preparation) ||
        !preparationValid(
            preparation, observation, envelope, request,
            manifest_digest)) {
        // Entering reserveInitialOpen crosses a durable mutation boundary.
        // A false return or inconsistent readback may mean that v4 committed
        // even though this process did not receive usable evidence.  Never
        // reopen the bridge or accept a second open in this boot.
        recovery_restart_required_ = true;
        clearSession();
        state_ = Role1MigrationTransportServiceState::Faulted;
        status_ = Role1MigrationTransportServiceStatus::ReservationRejected;
        return status_;
    }

    last_journal_status_ = journal_.finalizePreparedCampaign(
        journal_store_, intent, preparation, record_, admission);
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok ||
        admission.required_image_offset != 0 ||
        !requestIdEqual(admission.operation_id, envelope.message_id) ||
        admission.session_serial != binding.session_serial) {
        recovery_restart_required_ = true;
        clearSession();
        state_ = Role1MigrationTransportServiceState::Faulted;
        status_ = Role1MigrationTransportServiceStatus::JournalFailure;
        return status_;
    }

    inbound_message_id_ = envelope.message_id;
    board_revision_ = observation.board_revision;
    pairing_credential_generation_ =
        observation.pairing_credential_generation;
    const Role1MigrationRuntimeStatus opened = runtime_.openAuthenticated(
        binding_, record_.attempt_operation_id,
        request.signed_manifest, sizeof(request.signed_manifest),
        now_monotonic_ms);
    const Role1MigrationTransportServiceStatus mapped =
        mapRuntimeOpenResult(opened);
    if (mapped != Role1MigrationTransportServiceStatus::Ok) {
        return mapped;
    }
    if (record_.stage == Role1MigrationTransportStage::Prepared) {
        last_journal_status_ = journal_.advanceStage(
            journal_store_, Role1MigrationTransportStage::Prepared,
            Role1MigrationTransportStage::Accepted, record_);
        if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
            return abandonActiveAttempt(
                now_monotonic_ms,
                Role1MigrationTransportServiceStatus::JournalFailure);
        }
    }
    state_ = Role1MigrationTransportServiceState::ReadyWriteRequired;
    status_ = Role1MigrationTransportServiceStatus::NeedExactWrite;
    return status_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::acceptAuthenticatedStickyResume(
    const uint8_t *json,
    size_t json_length,
    const uint8_t tls_leaf_sha256[32],
    uint64_t now_monotonic_ms,
    uint64_t now_epoch_ms
) {
    if (state_ !=
            Role1MigrationTransportServiceState::StickyResumeRequired ||
        wire_ == nullptr || wire_capacity_ < 4U) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    if (json == nullptr || json_length == 0 ||
        tls_leaf_sha256 == nullptr ||
        json_length > kLanMaximumMessageBytes || now_monotonic_ms == 0 ||
        now_epoch_ms == 0) {
        status_ = Role1MigrationTransportServiceStatus::InvalidArgument;
        return status_;
    }

    LanEnvelope envelope = {};
    LanMigrationResumeRequest request = {};
    Role1MigrationStickyResumeObservation observation = {};
    Role1MigrationTransportAttemptAdmission admission = {};
    uint8_t manifest_digest[32] = {};
    struct ScopedWipe {
        LanMigrationResumeRequest &request;
        Role1MigrationStickyResumeObservation &observation;
        Role1MigrationTransportAttemptAdmission &admission;
        uint8_t *digest;
        ~ScopedWipe() {
            CryptoProvider::secureZero(&request, sizeof(request));
            CryptoProvider::secureZero(&observation, sizeof(observation));
            CryptoProvider::secureZero(&admission, sizeof(admission));
            CryptoProvider::secureZero(digest, 32);
        }
    } wipe{request, observation, admission, manifest_digest};

    last_lan_status_ = parseLanEnvelope(json, json_length, envelope);
    if (last_lan_status_ != LanStatus::Ok ||
        (last_lan_status_ = validateLanSecretFieldPlacement(envelope)) !=
            LanStatus::Ok ||
        (last_lan_status_ = validateLanFreshness(
             envelope, now_epoch_ms)) != LanStatus::Ok ||
        (last_lan_status_ = parseMigrationResumeRequest(
             envelope, request)) != LanStatus::Ok ||
        !requestIdEqual(request.campaign_operation_id,
                        record_.campaign.root_campaign_operation_id) ||
        !hashManifest(request.signed_manifest, manifest_digest) ||
        !bytesEqual(manifest_digest,
                    record_.campaign.signed_manifest_digest,
                    sizeof(manifest_digest))) {
        status_ = Role1MigrationTransportServiceStatus::LanRejected;
        return status_;
    }

    if (!platform_.authenticateStickyResume(
            envelope, request, json, json_length, tls_leaf_sha256,
            record_.campaign, record_.ingress_plane,
            record_.rx_cursor,
            record_.session_serial, observation) ||
        !resumeObservationValid(observation, envelope)) {
        status_ =
            Role1MigrationTransportServiceStatus::AuthenticationRejected;
        return status_;
    }

    last_journal_status_ = journal_.beginFreshAttempt(
        journal_store_, record_.campaign,
        request.attempt_operation_id,
        observation.binding.session_serial,
        envelope.sequence, record_, admission);
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok ||
        admission.required_image_offset != 0 ||
        !requestIdEqual(admission.operation_id,
                        request.attempt_operation_id) ||
        admission.session_serial != observation.binding.session_serial) {
        (void)platform_.rejectFreshAuthenticatedAttempt();
        recovery_restart_required_ = true;
        clearSession();
        state_ = Role1MigrationTransportServiceState::Faulted;
        status_ = last_journal_status_ ==
                Role1MigrationTransportStatus::Quarantined
            ? Role1MigrationTransportServiceStatus::Quarantined
            : Role1MigrationTransportServiceStatus::JournalFailure;
        return status_;
    }
    if (!platform_.bindFreshAuthenticatedAttempt(
            record_, observation.binding, request.attempt_operation_id,
            envelope.sequence)) {
        // The attempt is already durable.  A failed predecessor-to-attempt
        // binding is therefore a restart-only boundary; never pass the signed
        // plan to the runtime or admit another session in this boot.
        recovery_restart_required_ = true;
        (void)platform_.rejectFreshAuthenticatedAttempt();
        return abandonActiveAttempt(
            now_monotonic_ms,
            Role1MigrationTransportServiceStatus::FrozenObservationRejected);
    }

    binding_ = observation.binding;
    inbound_message_id_ = envelope.message_id;
    resume_challenge_nonce_ = request.challenge_nonce;
    board_revision_ = observation.board_revision;
    pairing_credential_generation_ =
        observation.pairing_credential_generation;
    const Role1MigrationRuntimeStatus opened = runtime_.openAuthenticated(
        binding_, record_.attempt_operation_id,
        request.signed_manifest, sizeof(request.signed_manifest),
        now_monotonic_ms);
    const Role1MigrationTransportServiceStatus mapped =
        mapRuntimeOpenResult(opened);
    if (mapped != Role1MigrationTransportServiceStatus::Ok) {
        return mapped;
    }
    if (record_.stage == Role1MigrationTransportStage::Prepared) {
        last_journal_status_ = journal_.advanceStage(
            journal_store_, Role1MigrationTransportStage::Prepared,
            Role1MigrationTransportStage::Accepted, record_);
        if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
            return abandonActiveAttempt(
                now_monotonic_ms,
                Role1MigrationTransportServiceStatus::JournalFailure);
        }
    }
    state_ = Role1MigrationTransportServiceState::
        HelloResultWriteRequired;
    status_ = Role1MigrationTransportServiceStatus::NeedExactWrite;
    return status_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::mapRuntimeOpenResult(
    Role1MigrationRuntimeStatus result
) {
    terminal_result_valid_ = false;
    CryptoProvider::secureZero(
        &terminal_result_, sizeof(terminal_result_));
    if (runtime_.recoveryRestartRequired()) {
        recovery_restart_required_ = true;
        transfer_required_ = false;
        (void)platform_.rejectFreshAuthenticatedAttempt();
        return abandonActiveAttempt(
            0, Role1MigrationTransportServiceStatus::RuntimeFailure);
    }
    if (result == Role1MigrationRuntimeStatus::Ok &&
        runtime_.state() == Role1MigrationRuntimeState::Streaming) {
        transfer_required_ = true;
        status_ = Role1MigrationTransportServiceStatus::Ok;
        return status_;
    }
    if (result == Role1MigrationRuntimeStatus::Completed &&
        runtime_.state() == Role1MigrationRuntimeState::Terminal &&
        runtime_.terminalResult(terminal_result_) &&
        terminalResultValid(terminal_result_) &&
        terminal_result_.completion_provenance !=
            Role1MigrationCompletionProvenance::Streamed) {
        terminal_result_valid_ = true;
        transfer_required_ = false;
        status_ = Role1MigrationTransportServiceStatus::Ok;
        return status_;
    }
    transfer_required_ = false;
    // A boot-scoped phase-12 capability was already bound to this exact
    // authenticated attempt.  Any runtime-open rejection (including a signed
    // manifest/plan mismatch before the coordinator consumes it) must burn the
    // capability and force restart; otherwise the same listener could admit a
    // second fresh attempt against a stale physical authorization.
    const bool phase12_restart_required =
        platform_.rejectFreshAuthenticatedAttempt();
    recovery_restart_required_ = recovery_restart_required_ ||
        phase12_restart_required;
    const Role1MigrationTransportServiceStatus failure =
        result == Role1MigrationRuntimeStatus::Completed
        ? Role1MigrationTransportServiceStatus::RuntimeContractFailure
        : Role1MigrationTransportServiceStatus::RuntimeFailure;
    return abandonActiveAttempt(0, failure);
}

Role1MigrationExactWriteKind
ProductionRole1MigrationTransportService::requiredWriteKind() const {
    switch (state_) {
        case Role1MigrationTransportServiceState::
                HelloResultWriteRequired:
            return Role1MigrationExactWriteKind::HelloResult;
        case Role1MigrationTransportServiceState::
                MandatorySnapshotWriteRequired:
            return Role1MigrationExactWriteKind::MandatorySnapshot;
        case Role1MigrationTransportServiceState::ReadyWriteRequired:
            return Role1MigrationExactWriteKind::Ready;
        case Role1MigrationTransportServiceState::
                TerminalResultWriteRequired:
            return Role1MigrationExactWriteKind::Terminal;
        default:
            return Role1MigrationExactWriteKind::None;
    }
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::buildRequiredWire(
    Role1MigrationExactWriteKind kind
) {
    clearWire();
    if (kind == Role1MigrationExactWriteKind::None ||
        record_.tx_next_sequence == 0 ||
        record_.tx_next_sequence >= record_.tx_reserved_end) {
        return Role1MigrationTransportServiceStatus::InvalidState;
    }

    LanMessageType type = LanMessageType::MigrationReady;
    core::RequestId correlation = record_.attempt_operation_id;
    if (kind == Role1MigrationExactWriteKind::HelloResult) {
        type = LanMessageType::HelloResult;
        correlation = inbound_message_id_;
    } else if (kind ==
            Role1MigrationExactWriteKind::MandatorySnapshot) {
        type = LanMessageType::Snapshot;
        correlation = last_outbound_message_id_;
    } else if (kind == Role1MigrationExactWriteKind::Terminal) {
        type = LanMessageType::MigrationResult;
    }

    LanOutboundEnvelope outbound = {};
    if (!platform_.makeFrozenOutboundEnvelope(
            type, correlation, record_.tx_next_sequence,
            binding_, outbound) ||
        !outboundEnvelopeValid(
            outbound, type, correlation, record_.tx_next_sequence)) {
        return Role1MigrationTransportServiceStatus::
            AuthenticationRejected;
    }

    size_t json_length = 0;
    last_lan_status_ = LanStatus::InvalidState;
    if (kind == Role1MigrationExactWriteKind::HelloResult) {
        last_lan_status_ = serializeHelloResult(
            outbound, resume_challenge_nonce_, board_revision_,
            pairing_credential_generation_, wire_ + 4,
            wire_capacity_ - 4U, json_length);
    } else if (kind ==
            Role1MigrationExactWriteKind::MandatorySnapshot) {
        last_lan_status_ = platform_.serializeFreshMandatorySnapshot(
            outbound, board_revision_, wire_ + 4,
            wire_capacity_ - 4U, json_length);
    } else if (kind == Role1MigrationExactWriteKind::Ready) {
        last_lan_status_ = serializeMigrationReady(
            outbound, record_.campaign.root_campaign_operation_id,
            record_.attempt_operation_id,
            kRole1MigrationMaximumChunkBytes, transfer_required_,
            wire_ + 4, wire_capacity_ - 4U, json_length);
    } else if (kind == Role1MigrationExactWriteKind::Terminal &&
               terminal_result_valid_ &&
               terminalResultValid(terminal_result_)) {
        last_lan_status_ = serializeMigrationResult(
            outbound, record_.campaign.root_campaign_operation_id,
            terminal_result_, wire_ + 4,
            wire_capacity_ - 4U, json_length);
    }
    if (last_lan_status_ != LanStatus::Ok || json_length == 0 ||
        json_length > wire_capacity_ - 4U || json_length > UINT32_MAX ||
        !parsedOutboundMatches(wire_ + 4, json_length, outbound)) {
        clearWire();
        return Role1MigrationTransportServiceStatus::LanRejected;
    }
    writeBe32(wire_, static_cast<uint32_t>(json_length));
    wire_length_ = json_length + 4U;
    last_outbound_message_id_ = outbound.message_id;
    return Role1MigrationTransportServiceStatus::Ok;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::beginRequiredExactWrite(
    Role1MigrationExactWritePump &fresh_pump
) {
    const Role1MigrationExactWriteKind kind = requiredWriteKind();
    if (kind == Role1MigrationExactWriteKind::None ||
        active_pump_ != nullptr || wire_length_ != 0) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    if (!platform_.revalidateFrozenSession(
            binding_, record_.attempt_operation_id)) {
        return abandonActiveAttempt(
            0, Role1MigrationTransportServiceStatus::
                   AuthenticationRejected);
    }
    status_ = buildRequiredWire(kind);
    if (status_ != Role1MigrationTransportServiceStatus::Ok) {
        return abandonActiveAttempt(0, status_);
    }
    const Role1MigrationExactWritePumpStatus begun = fresh_pump.begin(
        journal_, journal_store_, record_, kind,
        record_.attempt_operation_id, record_.session_serial,
        wire_, wire_length_);
    if (begun != Role1MigrationExactWritePumpStatus::Started) {
        clearWire();
        last_journal_status_ = fresh_pump.lastJournalStatus();
        status_ = Role1MigrationTransportServiceStatus::JournalFailure;
        return abandonActiveAttempt(0, status_);
    }
    active_pump_ = &fresh_pump;
    active_write_kind_ = kind;
    status_ = Role1MigrationTransportServiceStatus::Ok;
    return status_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::pumpRequiredExactWrite(
    Role1MigrationTlsExactWriteIo &io
) {
    if (active_pump_ == nullptr ||
        active_write_kind_ == Role1MigrationExactWriteKind::None ||
        state_ == Role1MigrationTransportServiceState::
            TerminalReciprocalCloseRequired) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    if (!platform_.revalidateFrozenSession(
            binding_, record_.attempt_operation_id)) {
        DisconnectWriteIo disconnect_io;
        (void)active_pump_->pumpWrite(disconnect_io);
        clearWire();
        active_pump_ = nullptr;
        active_write_kind_ = Role1MigrationExactWriteKind::None;
        return abandonActiveAttempt(
            0, Role1MigrationTransportServiceStatus::
                   AuthenticationRejected);
    }
    const Role1MigrationExactWritePumpStatus pumped =
        active_pump_->pumpWrite(io);
    if (pumped == Role1MigrationExactWritePumpStatus::WantRead) {
        status_ = Role1MigrationTransportServiceStatus::WantRead;
        return status_;
    }
    if (pumped == Role1MigrationExactWritePumpStatus::WantWrite) {
        status_ = Role1MigrationTransportServiceStatus::WantWrite;
        return status_;
    }
    if (pumped ==
            Role1MigrationExactWritePumpStatus::TerminalCloseRequired) {
        clearWire();
        state_ = Role1MigrationTransportServiceState::
            TerminalReciprocalCloseRequired;
        status_ = Role1MigrationTransportServiceStatus::
            TerminalReciprocalCloseRequired;
        return status_;
    }
    if (pumped != Role1MigrationExactWritePumpStatus::WriteComplete) {
        const bool terminal_delivery_failed =
            active_write_kind_ == Role1MigrationExactWriteKind::Terminal;
        recovery_restart_required_ = terminal_delivery_failed ||
            active_pump_->recoveryRestartRequired();
        last_journal_status_ = active_pump_->lastJournalStatus();
        clearWire();
        active_pump_ = nullptr;
        active_write_kind_ = Role1MigrationExactWriteKind::None;
        return abandonActiveAttempt(
            0, Role1MigrationTransportServiceStatus::ExactWriteFailure);
    }

    const Role1MigrationExactWriteKind completed = active_write_kind_;
    clearWire();
    active_pump_ = nullptr;
    active_write_kind_ = Role1MigrationExactWriteKind::None;
    return onExactWriteComplete(completed);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::onExactWriteComplete(
    Role1MigrationExactWriteKind kind
) {
    if (kind == Role1MigrationExactWriteKind::HelloResult) {
        state_ = Role1MigrationTransportServiceState::
            MandatorySnapshotWriteRequired;
    } else if (kind ==
            Role1MigrationExactWriteKind::MandatorySnapshot) {
        state_ = Role1MigrationTransportServiceState::ReadyWriteRequired;
    } else if (kind == Role1MigrationExactWriteKind::Ready) {
        if (record_.stage == Role1MigrationTransportStage::Accepted) {
            last_journal_status_ = journal_.advanceStage(
                journal_store_, Role1MigrationTransportStage::Accepted,
                Role1MigrationTransportStage::Frozen, record_);
            if (last_journal_status_ !=
                    Role1MigrationTransportStatus::Ok) {
                return abandonActiveAttempt(
                    0, Role1MigrationTransportServiceStatus::
                           JournalFailure);
            }
        }
        if (transfer_required_) {
            if (record_.stage != Role1MigrationTransportStage::Frozen ||
                runtime_.state() !=
                    Role1MigrationRuntimeState::Streaming) {
                return abandonActiveAttempt(
                    0, Role1MigrationTransportServiceStatus::
                           RuntimeContractFailure);
            }
            state_ = Role1MigrationTransportServiceState::
                RawArtifactStreaming;
            status_ = Role1MigrationTransportServiceStatus::
                NeedRawArtifactBytes;
            return status_;
        }
        return advanceCompletedStages();
    }
    status_ = Role1MigrationTransportServiceStatus::NeedExactWrite;
    return status_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::advanceCompletedStages() {
    if (!terminal_result_valid_ ||
        !terminalResultValid(terminal_result_) ||
        runtime_.state() != Role1MigrationRuntimeState::Terminal) {
        return abandonActiveAttempt(
            0, Role1MigrationTransportServiceStatus::
                   RuntimeContractFailure);
    }
    if (record_.stage == Role1MigrationTransportStage::Accepted) {
        last_journal_status_ = journal_.advanceStage(
            journal_store_, Role1MigrationTransportStage::Accepted,
            Role1MigrationTransportStage::Frozen, record_);
    }
    if (last_journal_status_ == Role1MigrationTransportStatus::Ok &&
        record_.stage == Role1MigrationTransportStage::Frozen) {
        last_journal_status_ = journal_.advanceStage(
            journal_store_, Role1MigrationTransportStage::Frozen,
            Role1MigrationTransportStage::CompatibilityTerminal,
            record_);
    }
    if (last_journal_status_ == Role1MigrationTransportStatus::Ok &&
        record_.stage ==
            Role1MigrationTransportStage::CompatibilityTerminal) {
        last_journal_status_ = journal_.advanceStage(
            journal_store_,
            Role1MigrationTransportStage::CompatibilityTerminal,
            Role1MigrationTransportStage::Completed, record_);
    }
    if (last_journal_status_ != Role1MigrationTransportStatus::Ok ||
        record_.stage != Role1MigrationTransportStage::Completed) {
        return abandonActiveAttempt(
            0, Role1MigrationTransportServiceStatus::JournalFailure);
    }
    state_ = Role1MigrationTransportServiceState::
        TerminalResultWriteRequired;
    status_ = Role1MigrationTransportServiceStatus::NeedExactWrite;
    return status_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::receiveRawAuthenticatedBytes(
    const uint8_t *bytes,
    size_t length,
    uint64_t now_monotonic_ms,
    size_t &consumed
) {
    consumed = 0;
    if (state_ !=
            Role1MigrationTransportServiceState::RawArtifactStreaming ||
        active_pump_ != nullptr || bytes == nullptr || length == 0 ||
        now_monotonic_ms == 0) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    if (!platform_.revalidateFrozenSession(
            binding_, record_.attempt_operation_id)) {
        return abandonActiveAttempt(
            now_monotonic_ms,
            Role1MigrationTransportServiceStatus::
                AuthenticationRejected);
    }
    const Role1MigrationRuntimeStatus received =
        runtime_.receiveAuthenticatedBytes(
            binding_, bytes, length, now_monotonic_ms, consumed);
    if (runtime_.recoveryRestartRequired()) {
        recovery_restart_required_ = true;
        terminal_result_valid_ = false;
        return abandonActiveAttempt(
            now_monotonic_ms,
            Role1MigrationTransportServiceStatus::RuntimeFailure);
    }
    if (received == Role1MigrationRuntimeStatus::Ok) {
        status_ = Role1MigrationTransportServiceStatus::
            NeedRawArtifactBytes;
        return status_;
    }
    if (received != Role1MigrationRuntimeStatus::Completed ||
        runtime_.state() != Role1MigrationRuntimeState::Terminal ||
        !runtime_.terminalResult(terminal_result_) ||
        !terminalResultValid(terminal_result_) ||
        terminal_result_.completion_provenance !=
            Role1MigrationCompletionProvenance::Streamed) {
        terminal_result_valid_ = false;
        return abandonActiveAttempt(
            now_monotonic_ms,
            Role1MigrationTransportServiceStatus::RuntimeFailure);
    }
    terminal_result_valid_ = true;
    transfer_required_ = false;
    return advanceCompletedStages();
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::pumpTerminalReciprocalClose(
    Role1MigrationTlsReciprocalCloseIo &io
) {
    if (state_ != Role1MigrationTransportServiceState::
            TerminalReciprocalCloseRequired ||
        active_pump_ == nullptr ||
        active_write_kind_ != Role1MigrationExactWriteKind::Terminal) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    const Role1MigrationExactWritePumpStatus pumped =
        active_pump_->pumpTerminalReciprocalClose(io);
    if (pumped == Role1MigrationExactWritePumpStatus::WantRead) {
        status_ = Role1MigrationTransportServiceStatus::WantRead;
        return status_;
    }
    if (pumped == Role1MigrationExactWritePumpStatus::WantWrite) {
        status_ = Role1MigrationTransportServiceStatus::WantWrite;
        return status_;
    }
    if (pumped ==
            Role1MigrationExactWritePumpStatus::TerminalCloseComplete) {
        terminal_restart_permitted_ = active_pump_->restartPermitted();
        active_pump_ = nullptr;
        active_write_kind_ = Role1MigrationExactWriteKind::None;
        clearSession();
        state_ = Role1MigrationTransportServiceState::KeepFrozenHandoff;
        status_ = terminal_restart_permitted_
            ? Role1MigrationTransportServiceStatus::KeepFrozen
            : Role1MigrationTransportServiceStatus::RuntimeContractFailure;
        return status_;
    }
    // Runtime has already reached Terminal and the journal just abandoned the
    // terminal receipt.  A same-boot fresh resume would reopen a terminal
    // runtime and burn attempts without producing new evidence.  Recovery is
    // therefore boot-only, where the journal and readback provenance are
    // reconstructed from durable state.
    recovery_restart_required_ = true;
    last_journal_status_ = active_pump_->lastJournalStatus();
    active_pump_ = nullptr;
    active_write_kind_ = Role1MigrationExactWriteKind::None;
    return abandonActiveAttempt(
        0, Role1MigrationTransportServiceStatus::TerminalCloseFailure);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::abandonActiveAttempt(
    uint64_t now_monotonic_ms,
    Role1MigrationTransportServiceStatus failure
) {
    recovery_restart_required_ = recovery_restart_required_ ||
        runtime_.recoveryRestartRequired();
    const Role1MigrationRuntimeState runtime_state = runtime_.state();
    if (runtime_state != Role1MigrationRuntimeState::Idle &&
        runtime_state != Role1MigrationRuntimeState::Terminal &&
        runtime_state != Role1MigrationRuntimeState::Aborted &&
        runtime_state != Role1MigrationRuntimeState::Faulted &&
        bindingStructurallyValid(binding_)) {
        (void)runtime_.disconnectAuthenticated(
            binding_, now_monotonic_ms);
    }
    recovery_restart_required_ = recovery_restart_required_ ||
        runtime_.recoveryRestartRequired();
    if (record_.attempt_state ==
            Role1MigrationTransportAttemptState::Active &&
        record_.exact_write_state !=
            Role1MigrationExactWriteState::Pending &&
        record_.stage != Role1MigrationTransportStage::Completed) {
        last_journal_status_ = journal_.abandonAttempt(
            journal_store_, record_.attempt_operation_id,
            record_.session_serial, record_);
        if (last_journal_status_ != Role1MigrationTransportStatus::Ok) {
            state_ = Role1MigrationTransportServiceState::Faulted;
            clearSession();
            status_ = Role1MigrationTransportServiceStatus::JournalFailure;
            return status_;
        }
    }
    active_pump_ = nullptr;
    active_write_kind_ = Role1MigrationExactWriteKind::None;
    clearWire();
    clearSession();
    state_ = recovery_restart_required_ ||
            record_.stage == Role1MigrationTransportStage::Quarantined
        ? Role1MigrationTransportServiceState::Faulted
        : Role1MigrationTransportServiceState::StickyResumeRequired;
    status_ = failure;
    return status_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::disconnect(
    uint64_t now_monotonic_ms
) {
    recovery_restart_required_ = recovery_restart_required_ ||
        runtime_.recoveryRestartRequired();
    if (state_ == Role1MigrationTransportServiceState::Uninitialized ||
        state_ == Role1MigrationTransportServiceState::InitialOpenAllowed ||
        state_ ==
            Role1MigrationTransportServiceState::StickyResumeRequired ||
        state_ == Role1MigrationTransportServiceState::KeepFrozenHandoff ||
        state_ == Role1MigrationTransportServiceState::Reconciled) {
        status_ = Role1MigrationTransportServiceStatus::InvalidState;
        return status_;
    }
    if (active_pump_ != nullptr) {
        const bool terminal_delivery_interrupted =
            active_write_kind_ == Role1MigrationExactWriteKind::Terminal ||
            state_ == Role1MigrationTransportServiceState::
                TerminalReciprocalCloseRequired;
        if (state_ == Role1MigrationTransportServiceState::
                TerminalReciprocalCloseRequired) {
            DisconnectCloseIo close_io;
            (void)active_pump_->pumpTerminalReciprocalClose(close_io);
        } else {
            DisconnectWriteIo write_io;
            (void)active_pump_->pumpWrite(write_io);
        }
        recovery_restart_required_ = terminal_delivery_interrupted ||
            active_pump_->recoveryRestartRequired();
        last_journal_status_ = active_pump_->lastJournalStatus();
        active_pump_ = nullptr;
        active_write_kind_ = Role1MigrationExactWriteKind::None;
    }
    return abandonActiveAttempt(
        now_monotonic_ms,
        Role1MigrationTransportServiceStatus::ExactWriteFailure);
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::tick(
    uint64_t now_monotonic_ms
) {
    recovery_restart_required_ = recovery_restart_required_ ||
        runtime_.recoveryRestartRequired();
    if (state_ == Role1MigrationTransportServiceState::Uninitialized ||
        state_ == Role1MigrationTransportServiceState::InitialOpenAllowed ||
        state_ ==
            Role1MigrationTransportServiceState::StickyResumeRequired ||
        state_ == Role1MigrationTransportServiceState::KeepFrozenHandoff ||
        state_ == Role1MigrationTransportServiceState::Reconciled ||
        state_ == Role1MigrationTransportServiceState::Faulted) {
        return status_;
    }
    const Role1MigrationRuntimeStatus ticked = runtime_.tick(
        now_monotonic_ms);
    if (ticked == Role1MigrationRuntimeStatus::Ok ||
        (ticked == Role1MigrationRuntimeStatus::Completed &&
         terminal_result_valid_)) {
        return status_;
    }
    return disconnect(now_monotonic_ms);
}

void ProductionRole1MigrationTransportService::clearWire() {
    if (wire_ != nullptr && wire_capacity_ != 0) {
        CryptoProvider::secureZero(wire_, wire_capacity_);
    }
    wire_length_ = 0;
}

void ProductionRole1MigrationTransportService::clearSession() {
    CryptoProvider::secureZero(&binding_, sizeof(binding_));
    CryptoProvider::secureZero(
        &inbound_message_id_, sizeof(inbound_message_id_));
    CryptoProvider::secureZero(
        &last_outbound_message_id_, sizeof(last_outbound_message_id_));
    CryptoProvider::secureZero(
        &resume_challenge_nonce_, sizeof(resume_challenge_nonce_));
    board_revision_ = 0;
    pairing_credential_generation_ = 0;
    transfer_required_ = false;
    CryptoProvider::secureZero(
        &terminal_result_, sizeof(terminal_result_));
    terminal_result_valid_ = false;
}

Role1MigrationTransportServiceState
ProductionRole1MigrationTransportService::state() const {
    return state_;
}

Role1MigrationTransportServiceStatus
ProductionRole1MigrationTransportService::status() const {
    return status_;
}

Role1MigrationTransportStatus
ProductionRole1MigrationTransportService::lastJournalStatus() const {
    return last_journal_status_;
}

LanStatus ProductionRole1MigrationTransportService::lastLanStatus() const {
    return last_lan_status_;
}

bool ProductionRole1MigrationTransportService::transferRequired() const {
    return transfer_required_;
}

bool ProductionRole1MigrationTransportService::restartPermitted() const {
    return state_ ==
            Role1MigrationTransportServiceState::KeepFrozenHandoff &&
        terminal_restart_permitted_;
}

bool ProductionRole1MigrationTransportService::
recoveryRestartRequired() const {
    return recovery_restart_required_ ||
        runtime_.recoveryRestartRequired();
}

const Role1MigrationTransportRecord &
ProductionRole1MigrationTransportService::journalRecord() const {
    return record_;
}

bool ProductionRole1MigrationTransportService::
initialOpenJournalAbsent() const {
    return state_ ==
            Role1MigrationTransportServiceState::InitialOpenAllowed &&
        last_journal_status_ == Role1MigrationTransportStatus::Empty;
}

bool ProductionRole1MigrationTransportService::initialOpenCommitEvidence(
    const core::RequestId &campaign_operation_id,
    const core::RequestId &attempt_operation_id,
    const uint8_t artifact_hash[32],
    uint8_t journal_hash[32]
) const {
    if (journal_hash == nullptr) return false;
    CryptoProvider::secureZero(journal_hash, 32);
    if (artifact_hash == nullptr ||
        state_ == Role1MigrationTransportServiceState::InitialOpenAllowed ||
        last_journal_status_ != Role1MigrationTransportStatus::Ok ||
        record_.attempt_history_count == 0 ||
        !requestIdEqual(
            record_.campaign.root_campaign_operation_id,
            campaign_operation_id) ||
        !requestIdEqual(
            record_.attempt_operation_history[0],
            attempt_operation_id) ||
        !bytesEqual(record_.campaign.signed_manifest_digest,
                    artifact_hash, 32)) {
        return false;
    }
    return journal_.currentImageSha256(journal_hash);
}

#if defined(RANGELINK_NATIVE_TESTING)
bool ProductionRole1MigrationTransportService::
volatileBuffersZeroizedForTesting() const {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < wire_capacity_; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | wire_[index]);
    }
    return aggregate == 0 && wire_length_ == 0 &&
        !wire_working_set_active_;
}

uint8_t *ProductionRole1MigrationTransportService::wireBytesForTesting(
    size_t &capacity
) {
    capacity = wire_capacity_;
    return wire_;
}
#endif

} // namespace production
} // namespace rangelink

#endif
