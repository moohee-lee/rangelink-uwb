#include "rangelink_production/role1_migration_runtime.h"

#include <limits.h>
#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kSessionBindingDomain[] =
    "RangeLink-v2/role1-migration-session-binding";

bool bytesZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return true;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool requestIdZero(const core::RequestId &value) {
    return bytesZero(value.bytes, sizeof(value.bytes));
}

bool requestIdEqual(
    const core::RequestId &left,
    const core::RequestId &right
) {
    return CryptoProvider::constantTimeEqual(
        left.bytes, right.bytes, sizeof(left.bytes));
}

uint64_t deadlineFrom(uint64_t now_ms, uint64_t duration_ms) {
    return now_ms > UINT64_MAX - duration_ms
        ? UINT64_MAX : now_ms + duration_ms;
}

void writeBe32(uint8_t *output, uint32_t value) {
    output[0] = static_cast<uint8_t>(value >> 24U);
    output[1] = static_cast<uint8_t>(value >> 16U);
    output[2] = static_cast<uint8_t>(value >> 8U);
    output[3] = static_cast<uint8_t>(value);
}

void writeBe64(uint8_t *output, uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
    }
}

bool recoverableReadbackMiss(PlatformRole1RescueInstallerStatus status) {
    return status == PlatformRole1RescueInstallerStatus::ReadbackFailure ||
        status == PlatformRole1RescueInstallerStatus::DigestMismatch ||
        status == PlatformRole1RescueInstallerStatus::DescriptorMismatch;
}

} // namespace

Role1MigrationRuntimeConfig Role1MigrationRuntimeConfig::secureDefaults() {
    return {
        kRole1MigrationStreamIdleTimeoutMs,
        kRole1MigrationAbsoluteTimeoutMs,
        kRole1MigrationMaximumImageBytes,
        static_cast<uint16_t>(kRole1MigrationMaximumChunkBytes),
    };
}

ProductionRole1MigrationRuntimeFacade::ProductionRole1MigrationRuntimeFacade(
    ProductionRole1MigrationPlanOwner &owner,
    Role1MigrationLocalContinuation &continuation,
    const Role1MigrationRuntimeConfig &config
) : owner_(owner), continuation_(continuation), config_(config), parser_(),
    state_(Role1MigrationRuntimeState::Idle),
    status_(Role1MigrationRuntimeStatus::Ok), operation_id_{},
    active_session_digest_{}, terminal_session_digest_{},
    terminal_operation_id_{}, expected_sequence_(0),
    expected_image_bytes_(0), received_image_bytes_(0),
    absolute_deadline_ms_(0), idle_deadline_ms_(0), last_now_ms_(0),
    clock_observed_(false), continuation_entered_(false),
    artifact_owned_(false), abort_issued_(false),
    terminal_result_valid_(false), terminal_result_{} {
    if (!configValid()) {
        state_ = Role1MigrationRuntimeState::Faulted;
        status_ = Role1MigrationRuntimeStatus::InvalidConfiguration;
    }
}

ProductionRole1MigrationRuntimeFacade::~ProductionRole1MigrationRuntimeFacade() {
    abortAttemptOnce();
    clearVolatileAttempt();
    CryptoProvider::secureZero(
        terminal_session_digest_, sizeof(terminal_session_digest_));
    CryptoProvider::secureZero(&terminal_result_, sizeof(terminal_result_));
}

bool ProductionRole1MigrationRuntimeFacade::configValid() const {
    return config_.stream_idle_timeout_ms != 0 &&
        config_.absolute_timeout_ms >= config_.stream_idle_timeout_ms &&
        config_.maximum_image_bytes != 0 &&
        config_.maximum_chunk_bytes != 0 &&
        config_.maximum_chunk_bytes <= kRole1MigrationMaximumChunkBytes;
}

bool ProductionRole1MigrationRuntimeFacade::structurallyValid(
    const Role1MigrationAuthenticatedSessionBinding &binding
) const {
    return !core::fixedBytesAreZero(binding.board_id) &&
        !core::fixedBytesAreZero(binding.pairing_credential_id) &&
        !core::fixedBytesAreZero(binding.session_nonce) &&
        binding.credential_key_id != 0 && binding.credential_epoch != 0 &&
        binding.session_serial != 0;
}

bool ProductionRole1MigrationRuntimeFacade::hashSessionBinding(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    uint8_t output[32]
) const {
    if (output == nullptr) return false;
    CryptoProvider::secureZero(output, 32);
    uint8_t numbers[20] = {};
    writeBe32(numbers, binding.credential_key_id);
    writeBe64(numbers + 4, binding.credential_epoch);
    writeBe64(numbers + 12, binding.session_serial);
    const ByteSpan spans[] = {
        {kSessionBindingDomain, sizeof(kSessionBindingDomain) - 1U},
        {binding.board_id.bytes, sizeof(binding.board_id.bytes)},
        {binding.pairing_credential_id.bytes,
         sizeof(binding.pairing_credential_id.bytes)},
        {numbers, sizeof(numbers)},
        {binding.session_nonce.bytes, sizeof(binding.session_nonce.bytes)},
    };
    const bool ok = CryptoProvider::sha256(spans, 5, output) ==
        CryptoStatus::Ok;
    CryptoProvider::secureZero(numbers, sizeof(numbers));
    if (!ok) CryptoProvider::secureZero(output, 32);
    return ok;
}

bool ProductionRole1MigrationRuntimeFacade::sameActiveSession(
    const Role1MigrationAuthenticatedSessionBinding &binding
) const {
    uint8_t digest[32] = {};
    const bool hashed = structurallyValid(binding) &&
        hashSessionBinding(binding, digest);
    const bool same = hashed && !bytesZero(
            active_session_digest_, sizeof(active_session_digest_)) &&
        CryptoProvider::constantTimeEqual(
            digest, active_session_digest_, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return same;
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::prepareAttempt(
    const uint8_t session_digest[32],
    const core::RequestId &operation_id,
    uint64_t now_ms
) {
    if (state_ == Role1MigrationRuntimeState::Terminal) {
        return Role1MigrationRuntimeStatus::AlreadyTerminal;
    }
    if (state_ != Role1MigrationRuntimeState::Idle &&
        state_ != Role1MigrationRuntimeState::Aborted &&
        state_ != Role1MigrationRuntimeState::Faulted) {
        return Role1MigrationRuntimeStatus::Busy;
    }
    if (state_ == Role1MigrationRuntimeState::Faulted &&
        status_ == Role1MigrationRuntimeStatus::InvalidConfiguration) {
        return Role1MigrationRuntimeStatus::InvalidConfiguration;
    }
    if (clock_observed_ && now_ms < last_now_ms_) {
        return Role1MigrationRuntimeStatus::ClockRegressed;
    }
    if ((state_ == Role1MigrationRuntimeState::Aborted ||
         state_ == Role1MigrationRuntimeState::Faulted) &&
        (CryptoProvider::constantTimeEqual(
             session_digest, terminal_session_digest_, 32) ||
         requestIdEqual(operation_id, terminal_operation_id_))) {
        return Role1MigrationRuntimeStatus::ReplayRejected;
    }

    clearVolatileAttempt();
    CryptoProvider::secureZero(&terminal_result_, sizeof(terminal_result_));
    terminal_result_valid_ = false;
    operation_id_ = operation_id;
    memcpy(active_session_digest_, session_digest,
           sizeof(active_session_digest_));
    state_ = Role1MigrationRuntimeState::Freezing;
    status_ = Role1MigrationRuntimeStatus::Ok;
    expected_sequence_ = 0;
    expected_image_bytes_ = 0;
    received_image_bytes_ = 0;
    absolute_deadline_ms_ = deadlineFrom(
        now_ms, config_.absolute_timeout_ms);
    idle_deadline_ms_ = deadlineFrom(
        now_ms, config_.stream_idle_timeout_ms);
    last_now_ms_ = now_ms;
    clock_observed_ = true;
    continuation_entered_ = true;
    abort_issued_ = false;
    return Role1MigrationRuntimeStatus::Ok;
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::mapContinuationStatus(
    Role1MigrationContinuationStatus status,
    bool publication
) const {
    if (status == Role1MigrationContinuationStatus::Ok ||
        status == Role1MigrationContinuationStatus::AlreadyComplete) {
        return status == Role1MigrationContinuationStatus::AlreadyComplete
            ? Role1MigrationRuntimeStatus::Completed
            : Role1MigrationRuntimeStatus::Ok;
    }
    if (status == Role1MigrationContinuationStatus::AuthenticationRejected) {
        return Role1MigrationRuntimeStatus::AuthenticationRejected;
    }
    if (status == Role1MigrationContinuationStatus::ManifestRejected) {
        return Role1MigrationRuntimeStatus::ManifestRejected;
    }
    if (status == Role1MigrationContinuationStatus::FrozenRootMismatch ||
        status == Role1MigrationContinuationStatus::Quarantined) {
        return Role1MigrationRuntimeStatus::FrozenRootRejected;
    }
    if (status == Role1MigrationContinuationStatus::ResourceLimit) {
        return Role1MigrationRuntimeStatus::ResourceLimit;
    }
    return publication ? Role1MigrationRuntimeStatus::PublicationFailure
                       : Role1MigrationRuntimeStatus::FrozenRootRejected;
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::mapInstallerStatus(
    PlatformRole1RescueInstallerStatus status
) const {
    if (status == PlatformRole1RescueInstallerStatus::ResourceLimit) {
        return Role1MigrationRuntimeStatus::ResourceLimit;
    }
    if (status == PlatformRole1RescueInstallerStatus::ManifestRejected ||
        status == PlatformRole1RescueInstallerStatus::PolicyRejected ||
        status == PlatformRole1RescueInstallerStatus::TransactionRejected) {
        return Role1MigrationRuntimeStatus::ManifestRejected;
    }
    return Role1MigrationRuntimeStatus::InstallerFailure;
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::openAuthenticated(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const core::RequestId &operation_id,
    const uint8_t *encoded_signed_manifest,
    size_t encoded_signed_manifest_length,
    uint64_t now_ms
) {
    if (!configValid()) return Role1MigrationRuntimeStatus::InvalidConfiguration;
    if (!structurallyValid(binding) || requestIdZero(operation_id)) {
        return Role1MigrationRuntimeStatus::AuthenticationRejected;
    }
    if (encoded_signed_manifest == nullptr ||
        encoded_signed_manifest_length != kOtaManifestV2Bytes) {
        return Role1MigrationRuntimeStatus::InvalidArgument;
    }
    uint8_t session_digest[32] = {};
    if (!hashSessionBinding(binding, session_digest)) {
        return Role1MigrationRuntimeStatus::ResourceLimit;
    }
    Role1MigrationRuntimeStatus prepared = prepareAttempt(
        session_digest, operation_id, now_ms);
    CryptoProvider::secureZero(session_digest, sizeof(session_digest));
    if (prepared != Role1MigrationRuntimeStatus::Ok) return prepared;

    OtaManifestV2 manifest = {};
    Role1RescueInstallPlan plan = {};
    uint8_t canonical_manifest[kOtaManifestV2Bytes] = {};
    struct ScopedOpenWipe {
        OtaManifestV2 &manifest;
        Role1RescueInstallPlan &plan;
        uint8_t *canonical;
        ~ScopedOpenWipe() {
            CryptoProvider::secureZero(&manifest, sizeof(manifest));
            CryptoProvider::secureZero(&plan, sizeof(plan));
            CryptoProvider::secureZero(canonical, kOtaManifestV2Bytes);
        }
    } wipe{manifest, plan, canonical_manifest};

    if (decodeOtaManifestV2(
            encoded_signed_manifest, encoded_signed_manifest_length,
            manifest) != OtaStatus::Ok ||
        encodeOtaManifestV2(manifest, canonical_manifest) != OtaStatus::Ok ||
        !CryptoProvider::constantTimeEqual(
            canonical_manifest, encoded_signed_manifest,
            sizeof(canonical_manifest)) ||
        manifest.image_role != OtaImageRole::V5RescueMigrator ||
        !manifest.production_profile || manifest.image_size == 0 ||
        manifest.image_size > config_.maximum_image_bytes) {
        return failAttempt(
            manifest.image_size > config_.maximum_image_bytes
                ? Role1MigrationRuntimeStatus::SizeExceeded
                : Role1MigrationRuntimeStatus::ManifestRejected,
            Role1MigrationRuntimeState::Faulted);
    }

    const Role1MigrationContinuationStatus derived =
        continuation_.deriveSignedRescueInstallPlan(
            binding, operation_id, manifest, plan);
    const Role1MigrationRuntimeStatus derivation_status =
        mapContinuationStatus(derived, false);
    if (derivation_status == Role1MigrationRuntimeStatus::Completed) {
        continuation_entered_ = false;
        expected_image_bytes_ = manifest.image_size;
        recordTerminal(
            Role1MigrationRuntimeStatus::Completed,
            Role1MigrationCompletionProvenance::PreviouslyCompleted);
        clearVolatileAttempt();
        state_ = Role1MigrationRuntimeState::Terminal;
        status_ = Role1MigrationRuntimeStatus::Completed;
        return status_;
    }
    if (derivation_status != Role1MigrationRuntimeStatus::Ok ||
        encodeOtaManifestV2(
            plan.signed_manifest, canonical_manifest) != OtaStatus::Ok ||
        !CryptoProvider::constantTimeEqual(
            canonical_manifest, encoded_signed_manifest,
            sizeof(canonical_manifest))) {
        return failAttempt(
            derivation_status == Role1MigrationRuntimeStatus::Ok
                ? Role1MigrationRuntimeStatus::FrozenRootRejected
                : derivation_status,
            Role1MigrationRuntimeState::Faulted);
    }
    expected_image_bytes_ = manifest.image_size;

    const PlatformRole1RescueInstallerStatus installer_prepared =
        owner_.prepareSignedRescueArtifact(plan);
    if (installer_prepared != PlatformRole1RescueInstallerStatus::Ok) {
        return failAttempt(
            mapInstallerStatus(installer_prepared),
            Role1MigrationRuntimeState::Faulted);
    }
    artifact_owned_ = true;

    const Role1MigrationRuntimeStatus preparation = mapContinuationStatus(
        continuation_.prepareRescueInstallPublication(
            operation_id_, owner_), true);
    if (preparation == Role1MigrationRuntimeStatus::Completed) {
        owner_.abortArtifactDelivery();
        artifact_owned_ = false;
        continuation_entered_ = false;
        recordTerminal(
            Role1MigrationRuntimeStatus::Completed,
            Role1MigrationCompletionProvenance::PreviouslyCompleted);
        clearVolatileAttempt();
        state_ = Role1MigrationRuntimeState::Terminal;
        status_ = Role1MigrationRuntimeStatus::Completed;
        return status_;
    }
    if (preparation != Role1MigrationRuntimeStatus::Ok) {
        return failAttempt(
            preparation, Role1MigrationRuntimeState::Faulted);
    }

    if (!owner_.rescueArtifactRequiresOffsetZeroRewrite()) {
        state_ = Role1MigrationRuntimeState::Readback;
        const PlatformRole1RescueInstallerStatus recovery =
            owner_.recoverSignedRescueArtifact();
        if (recovery == PlatformRole1RescueInstallerStatus::Ok) {
            return publish(true);
        }
        if (!recoverableReadbackMiss(recovery)) {
            return failAttempt(
                mapInstallerStatus(recovery),
                Role1MigrationRuntimeState::Faulted);
        }
    }

    state_ = Role1MigrationRuntimeState::Freezing;
    const PlatformRole1RescueInstallerStatus begun =
        owner_.beginSignedRescueArtifact();
    if (begun != PlatformRole1RescueInstallerStatus::Ok) {
        return failAttempt(
            mapInstallerStatus(begun),
            Role1MigrationRuntimeState::Faulted);
    }
    state_ = Role1MigrationRuntimeState::Streaming;
    status_ = Role1MigrationRuntimeStatus::Ok;
    return status_;
}

Role1MigrationRuntimeStatus ProductionRole1MigrationRuntimeFacade::tick(
    uint64_t now_ms
) {
    if (state_ == Role1MigrationRuntimeState::Terminal) {
        return Role1MigrationRuntimeStatus::AlreadyTerminal;
    }
    if (state_ == Role1MigrationRuntimeState::Aborted ||
        state_ == Role1MigrationRuntimeState::Faulted) {
        return status_;
    }
    if (clock_observed_ && now_ms < last_now_ms_) {
        return failAttempt(
            Role1MigrationRuntimeStatus::ClockRegressed,
            Role1MigrationRuntimeState::Faulted);
    }
    last_now_ms_ = now_ms;
    clock_observed_ = true;
    if (state_ == Role1MigrationRuntimeState::Streaming &&
        (now_ms >= idle_deadline_ms_ || now_ms >= absolute_deadline_ms_)) {
        return failAttempt(
            Role1MigrationRuntimeStatus::DeadlineExceeded,
            Role1MigrationRuntimeState::Faulted);
    }
    return Role1MigrationRuntimeStatus::Ok;
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::receiveAuthenticatedBytes(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    const uint8_t *bytes,
    size_t length,
    uint64_t now_ms,
    size_t &consumed
) {
    consumed = 0;
    const Role1MigrationRuntimeStatus time_status = tick(now_ms);
    if (time_status != Role1MigrationRuntimeStatus::Ok) return time_status;
    if (state_ != Role1MigrationRuntimeState::Streaming) {
        return Role1MigrationRuntimeStatus::InvalidState;
    }
    if (!sameActiveSession(binding)) {
        return Role1MigrationRuntimeStatus::WrongSession;
    }
    if (bytes == nullptr || length == 0) {
        return Role1MigrationRuntimeStatus::InvalidArgument;
    }

    while (consumed < length) {
        size_t parsed = 0;
        Role1MigrationFrameView frame = {};
        const Role1MigrationFrameParseStatus parse_status = parser_.feed(
            bytes + consumed, length - consumed, parsed, frame);
        consumed += parsed;
        if (parse_status == Role1MigrationFrameParseStatus::NeedMore) {
            return Role1MigrationRuntimeStatus::Ok;
        }
        if (parse_status != Role1MigrationFrameParseStatus::FrameReady) {
            return failAttempt(
                parse_status == Role1MigrationFrameParseStatus::SizeExceeded
                    ? Role1MigrationRuntimeStatus::SizeExceeded
                    : Role1MigrationRuntimeStatus::ProtocolFault,
                Role1MigrationRuntimeState::Faulted);
        }
        const bool trailing = frame.type == Role1MigrationFrameType::Finish &&
            consumed != length;
        const Role1MigrationRuntimeStatus frame_status = consumeFrame(
            frame, trailing, now_ms);
        if (frame_status != Role1MigrationRuntimeStatus::Ok) {
            return frame_status;
        }
    }
    return Role1MigrationRuntimeStatus::Ok;
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::consumeFrame(
    const Role1MigrationFrameView &frame,
    bool has_trailing_input,
    uint64_t now_ms
) {
    if (frame.sequence != expected_sequence_ ||
        (frame.type == Role1MigrationFrameType::ImageChunk &&
         expected_sequence_ == UINT32_MAX) || has_trailing_input) {
        return failAttempt(
            Role1MigrationRuntimeStatus::ProtocolFault,
            Role1MigrationRuntimeState::Faulted);
    }

    if (frame.type == Role1MigrationFrameType::ImageChunk) {
        if (frame.payload == nullptr || frame.payload_length == 0 ||
            frame.payload_length > config_.maximum_chunk_bytes ||
            frame.payload_length > UINT32_MAX - received_image_bytes_ ||
            received_image_bytes_ + frame.payload_length >
                expected_image_bytes_) {
            return failAttempt(
                Role1MigrationRuntimeStatus::SizeExceeded,
                Role1MigrationRuntimeState::Faulted);
        }
        // The offset is local-only and advances only after one successful
        // installer call.  There is no suffix retry after a short/failed write.
        const PlatformRole1RescueInstallerStatus written =
            owner_.writeSignedRescueArtifact(
                received_image_bytes_, frame.payload, frame.payload_length);
        if (written != PlatformRole1RescueInstallerStatus::Ok) {
            return failAttempt(
                mapInstallerStatus(written),
                Role1MigrationRuntimeState::Faulted);
        }
        received_image_bytes_ += static_cast<uint32_t>(frame.payload_length);
        ++expected_sequence_;
        parser_.consumeFrame();
        idle_deadline_ms_ = deadlineFrom(
            now_ms, config_.stream_idle_timeout_ms);
        status_ = Role1MigrationRuntimeStatus::Ok;
        return status_;
    }

    if (received_image_bytes_ != expected_image_bytes_) {
        return failAttempt(
            Role1MigrationRuntimeStatus::SizeExceeded,
            Role1MigrationRuntimeState::Faulted);
    }
    parser_.consumeFrame();
    state_ = Role1MigrationRuntimeState::Readback;
    const PlatformRole1RescueInstallerStatus finished =
        owner_.finishSignedRescueArtifact();
    if (finished != PlatformRole1RescueInstallerStatus::Ok ||
        !owner_.hasVerifiedInstalledRescue()) {
        return failAttempt(
            mapInstallerStatus(finished),
            Role1MigrationRuntimeState::Faulted);
    }
    return publish(false);
}

Role1MigrationRuntimeStatus ProductionRole1MigrationRuntimeFacade::publish(
    bool recovered_from_readback
) {
    if (!owner_.hasVerifiedInstalledRescue()) {
        return failAttempt(
            Role1MigrationRuntimeStatus::PublicationFailure,
            Role1MigrationRuntimeState::Faulted);
    }
    state_ = Role1MigrationRuntimeState::Publishing;
    const Role1MigrationRuntimeStatus publication = mapContinuationStatus(
        continuation_.publishVerifiedRescueInstall(operation_id_, owner_), true);
    if ((publication != Role1MigrationRuntimeStatus::Ok &&
         publication != Role1MigrationRuntimeStatus::Completed) ||
        owner_.hasVerifiedInstalledRescue()) {
        return failAttempt(
            publication == Role1MigrationRuntimeStatus::Ok ||
                    publication == Role1MigrationRuntimeStatus::Completed
                ? Role1MigrationRuntimeStatus::PublicationFailure
                : publication,
            Role1MigrationRuntimeState::Faulted);
    }
    artifact_owned_ = false;
    continuation_entered_ = false;
    recordTerminal(
        Role1MigrationRuntimeStatus::Completed,
        recovered_from_readback
            ? Role1MigrationCompletionProvenance::FullReadbackRecovery
            : Role1MigrationCompletionProvenance::Streamed);
    clearVolatileAttempt();
    state_ = Role1MigrationRuntimeState::Terminal;
    status_ = Role1MigrationRuntimeStatus::Completed;
    return status_;
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::disconnectAuthenticated(
    const Role1MigrationAuthenticatedSessionBinding &binding,
    uint64_t now_ms
) {
    const Role1MigrationRuntimeStatus time_status = tick(now_ms);
    if (time_status != Role1MigrationRuntimeStatus::Ok) return time_status;
    if (!sameActiveSession(binding)) {
        return Role1MigrationRuntimeStatus::WrongSession;
    }
    return failAttempt(
        Role1MigrationRuntimeStatus::Disconnected,
        Role1MigrationRuntimeState::Aborted);
}

void ProductionRole1MigrationRuntimeFacade::abortAttemptOnce() {
    if (abort_issued_) return;
    if (artifact_owned_) owner_.abortArtifactDelivery();
    if (continuation_entered_ && !requestIdZero(operation_id_)) {
        continuation_.abortRole1Migration(operation_id_);
    }
    artifact_owned_ = false;
    continuation_entered_ = false;
    abort_issued_ = true;
}

void ProductionRole1MigrationRuntimeFacade::recordTerminal(
    Role1MigrationRuntimeStatus status,
    Role1MigrationCompletionProvenance provenance
) {
    memcpy(terminal_session_digest_, active_session_digest_,
           sizeof(terminal_session_digest_));
    terminal_operation_id_ = operation_id_;
    terminal_result_.status = status;
    terminal_result_.operation_id = operation_id_;
    terminal_result_.expected_image_bytes = expected_image_bytes_;
    terminal_result_.received_image_bytes = received_image_bytes_;
    terminal_result_.completion_provenance = provenance;
    terminal_result_.recovered_from_full_readback =
        role1MigrationRecoveredFromFullReadback(provenance);
    terminal_result_valid_ = true;
}

void ProductionRole1MigrationRuntimeFacade::clearVolatileAttempt() {
    parser_.reset();
    CryptoProvider::secureZero(&operation_id_, sizeof(operation_id_));
    CryptoProvider::secureZero(
        active_session_digest_, sizeof(active_session_digest_));
    expected_sequence_ = 0;
    expected_image_bytes_ = 0;
    received_image_bytes_ = 0;
    absolute_deadline_ms_ = 0;
    idle_deadline_ms_ = 0;
    artifact_owned_ = false;
    continuation_entered_ = false;
}

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::failAttempt(
    Role1MigrationRuntimeStatus status,
    Role1MigrationRuntimeState terminal_state
) {
    if (state_ == Role1MigrationRuntimeState::Terminal) {
        return Role1MigrationRuntimeStatus::AlreadyTerminal;
    }
    if (state_ == Role1MigrationRuntimeState::Aborted ||
        state_ == Role1MigrationRuntimeState::Faulted) {
        return status_;
    }
    abortAttemptOnce();
    recordTerminal(
        status, Role1MigrationCompletionProvenance::Streamed);
    clearVolatileAttempt();
    state_ = terminal_state;
    status_ = status;
    return status_;
}

Role1MigrationRuntimeState
ProductionRole1MigrationRuntimeFacade::state() const { return state_; }

Role1MigrationRuntimeStatus
ProductionRole1MigrationRuntimeFacade::status() const { return status_; }

uint32_t ProductionRole1MigrationRuntimeFacade::expectedSequence() const {
    return expected_sequence_;
}

uint32_t ProductionRole1MigrationRuntimeFacade::receivedImageBytes() const {
    return received_image_bytes_;
}

bool ProductionRole1MigrationRuntimeFacade::recoveryRestartRequired() const {
    return owner_.rescueArtifactRecoveryRestartRequired();
}

bool ProductionRole1MigrationRuntimeFacade::terminalResult(
    Role1MigrationTerminalResult &output
) const {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!terminal_result_valid_) return false;
    output = terminal_result_;
    return true;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_MIGRATION_RUNTIME_STANDALONE)
bool ProductionRole1MigrationRuntimeFacade::
volatileBuffersZeroizedForTesting() const {
    return parser_.buffersZeroizedForTesting() &&
        bytesZero(active_session_digest_, sizeof(active_session_digest_)) &&
        requestIdZero(operation_id_);
}
#endif

} // namespace production
} // namespace rangelink
