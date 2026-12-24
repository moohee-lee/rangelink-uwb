#include "rangelink_production/lan_serialization.h"

#include <string.h>

#include "rangelink_core/alias.h"
#include "rangelink_production/private_sensitive_stack_bytes.h"
#include "rangelink_production/role1_migration_runtime.h"

namespace rangelink {
namespace production {
namespace {

static_assert(kPersistentRegistrationCapacity ==
                  rangelink::protocol::kLanMaxRegistrationSubjectsPerSnapshot,
              "live registrations plus tombstones must share one capacity");

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

class JsonWriter {
public:
    JsonWriter(uint8_t *output, size_t capacity)
        : output_(output), capacity_(capacity), position_(0), depth_(0),
          after_key_(false), ok_(output != nullptr && capacity != 0) {
        memset(first_, 0, sizeof(first_));
    }

    void beginObject() { beginContainer('{'); }
    void endObject() { endContainer('}'); }
    void beginArray() { beginContainer('['); }
    void endArray() { endContainer(']'); }

    void key(const char *value) {
        if (!ok_ || value == nullptr || depth_ == 0 || after_key_) {
            ok_ = false;
            return;
        }
        separator();
        quoted(reinterpret_cast<const uint8_t *>(value), strlen(value));
        byte(':');
        after_key_ = true;
    }

    void string(const char *value) {
        if (value == nullptr) {
            ok_ = false;
            return;
        }
        string(reinterpret_cast<const uint8_t *>(value), strlen(value));
    }

    void string(const uint8_t *value, size_t length) {
        beforeValue();
        quoted(value, length);
    }

    void boolean(bool value) {
        beforeValue();
        literal(value ? "true" : "false");
    }

    void nullValue() {
        beforeValue();
        literal("null");
    }

    void unsignedNumber(uint64_t value) {
        beforeValue();
        decimal(value, false);
    }

    void signedNumber(int32_t value) {
        beforeValue();
        if (value < 0) byte('-');
        decimal(value < 0 ? static_cast<uint64_t>(-static_cast<int64_t>(value))
                          : static_cast<uint64_t>(value), false);
    }

    void unsignedString(uint64_t value) {
        beforeValue();
        decimal(value, true);
    }

    bool finish(size_t &length) {
        length = 0;
        if (!ok_ || depth_ != 0 || after_key_ || position_ >= capacity_) {
            return false;
        }
        output_[position_] = 0;
        length = position_;
        return true;
    }

private:
    uint8_t *output_;
    size_t capacity_;
    size_t position_;
    uint8_t depth_;
    bool first_[8];
    bool after_key_;
    bool ok_;

    void byte(char value) {
        if (!ok_ || position_ >= capacity_) {
            ok_ = false;
            return;
        }
        output_[position_++] = static_cast<uint8_t>(value);
    }

    void literal(const char *value) {
        if (!ok_ || value == nullptr) {
            ok_ = false;
            return;
        }
        const size_t length = strlen(value);
        if (length > capacity_ - position_) {
            ok_ = false;
            return;
        }
        memcpy(output_ + position_, value, length);
        position_ += length;
    }

    void separator() {
        if (!ok_ || depth_ == 0) {
            ok_ = false;
            return;
        }
        if (!first_[depth_ - 1U]) byte(',');
        first_[depth_ - 1U] = false;
    }

    void beforeValue() {
        if (!ok_) return;
        if (after_key_) {
            after_key_ = false;
            return;
        }
        if (depth_ == 0) {
            if (position_ != 0) ok_ = false;
            return;
        }
        separator();
    }

    void beginContainer(char token) {
        beforeValue();
        if (!ok_ || depth_ >= sizeof(first_)) {
            ok_ = false;
            return;
        }
        byte(token);
        first_[depth_++] = true;
    }

    void endContainer(char token) {
        if (!ok_ || depth_ == 0 || after_key_) {
            ok_ = false;
            return;
        }
        --depth_;
        byte(token);
    }

    void quoted(const uint8_t *value, size_t length) {
        if (!ok_ || value == nullptr) {
            ok_ = false;
            return;
        }
        static const char hex[] = "0123456789abcdef";
        byte('"');
        for (size_t index = 0; index < length && ok_; ++index) {
            const uint8_t character = value[index];
            if (character == '"' || character == '\\') {
                byte('\\');
                byte(static_cast<char>(character));
            } else if (character < 0x20U) {
                literal("\\u00");
                byte(hex[character >> 4U]);
                byte(hex[character & 0x0FU]);
            } else {
                byte(static_cast<char>(character));
            }
        }
        byte('"');
    }

    void decimal(uint64_t value, bool quote) {
        char reversed[20] = {};
        size_t count = 0;
        do {
            reversed[count++] = static_cast<char>('0' + value % 10U);
            value /= 10U;
        } while (value != 0 && count < sizeof(reversed));
        if (quote) byte('"');
        while (count != 0) byte(reversed[--count]);
        if (quote) byte('"');
    }
};

const char *messageTypeName(LanMessageType type) {
    switch (type) {
        case LanMessageType::PairingClaimRequest: return "pairing.claim.request";
        case LanMessageType::PairingButtonRequest: return "pairing.button.request";
        case LanMessageType::PairingClaimResult: return "pairing.claim.result";
        case LanMessageType::HelloRequest: return "hello.request";
        case LanMessageType::HelloResult: return "hello.result";
        case LanMessageType::Snapshot: return "snapshot";
        case LanMessageType::RegistrationPending: return "registration.pending";
        case LanMessageType::RegistrationDecision: return "registration.decision";
        case LanMessageType::RegistrationResult: return "registration.result";
        case LanMessageType::ThresholdSet: return "threshold.set";
        case LanMessageType::ThresholdResult: return "threshold.result";
        case LanMessageType::RangingSample: return "ranging.sample";
        case LanMessageType::RangingBatch: return "ranging.batch";
        case LanMessageType::PresenceChanged: return "presence.changed";
        case LanMessageType::Heartbeat: return "heartbeat";
        case LanMessageType::Ack: return "ack";
        case LanMessageType::Error: return "error";
        case LanMessageType::ControllerRotatePrepare:
            return "controller.rotate.prepare";
        case LanMessageType::ControllerRotatePrepareResult:
            return "controller.rotate.prepare.result";
        case LanMessageType::ControllerRotateProve:
            return "controller.rotate.prove";
        case LanMessageType::ControllerRotateProveResult:
            return "controller.rotate.prove.result";
        case LanMessageType::ControllerRotateCommit:
            return "controller.rotate.commit";
        case LanMessageType::ControllerRotateCommitResult:
            return "controller.rotate.commit.result";
        case LanMessageType::OwnerRecoveryChallenge:
            return "owner.recovery.challenge";
        case LanMessageType::OwnerRecoveryChallengeResult:
            return "owner.recovery.challenge.result";
        case LanMessageType::OwnerRecoveryAuthorize:
            return "owner.recovery.authorize";
        case LanMessageType::OwnerRecoveryAuthorizeResult:
            return "owner.recovery.authorize.result";
        case LanMessageType::TlsRotateStage: return "tls.rotate.stage";
        case LanMessageType::TlsRotateStageResult:
            return "tls.rotate.stage.result";
        case LanMessageType::TlsRotateProbe: return "tls.rotate.probe";
        case LanMessageType::TlsRotateProbeResult:
            return "tls.rotate.probe.result";
        case LanMessageType::TlsRotateActivate: return "tls.rotate.activate";
        case LanMessageType::TlsRotateActivateResult:
            return "tls.rotate.activate.result";
        case LanMessageType::TlsRotateFinalize: return "tls.rotate.finalize";
        case LanMessageType::TlsRotateFinalizeResult:
            return "tls.rotate.finalize.result";
        case LanMessageType::MigrationResume: return "migration.resume";
        case LanMessageType::MigrationOpen: return "migration.open";
        case LanMessageType::MigrationReady: return "migration.ready";
        case LanMessageType::MigrationResult: return "migration.result";
        case LanMessageType::MigrationCutover: return "migration.cutover";
        case LanMessageType::MigrationCutoverResult:
            return "migration.cutover.result";
    }
    return nullptr;
}

const char *registrationStateName(
    PersistentRegistrationState state,
    bool deleted
) {
    if (deleted) return "deleted";
    switch (state) {
        case PersistentRegistrationState::Pending: return "pending";
        case PersistentRegistrationState::Approved: return "approved";
        case PersistentRegistrationState::Rejected: return "rejected";
        case PersistentRegistrationState::Expired: return "expired";
        case PersistentRegistrationState::Revoked: return "revoked";
        case PersistentRegistrationState::Unregistered: break;
    }
    return nullptr;
}

bool writeBase64(JsonWriter &writer, const uint8_t *value, size_t length) {
    SensitiveStackBytes<87> encoded;
    size_t encoded_length = 0;
    if (encodeBase64UrlExact(
            value, length, reinterpret_cast<char *>(encoded.data()),
            encoded.size(),
                             encoded_length) != LanStatus::Ok) return false;
    writer.string(encoded.data(), encoded_length);
    return true;
}

bool writeUuid(JsonWriter &writer, const core::RequestId &value) {
    char encoded[37] = {};
    if (formatLowercaseUuid(value, encoded) != LanStatus::Ok) return false;
    writer.string(reinterpret_cast<const uint8_t *>(encoded), 36);
    return true;
}

bool beginEnvelope(JsonWriter &writer, const LanOutboundEnvelope &envelope) {
    const char *type = messageTypeName(envelope.type);
    if (type == nullptr ||
        envelope.protocol_minor > rangelink::protocol::kLanCurrentMinor ||
        envelope.sent_at_ms == 0 ||
        envelope.expires_at_ms < envelope.sent_at_ms ||
        core::fixedBytesAreZero(envelope.message_id) ||
        core::fixedBytesAreZero(envelope.board_id) ||
        core::fixedBytesAreZero(envelope.pairing_credential_id) ||
        core::fixedBytesAreZero(envelope.session_nonce)) return false;
    writer.beginObject();
    writer.key("protocol"); writer.beginObject();
    writer.key("major"); writer.unsignedNumber(2);
    writer.key("minor"); writer.unsignedNumber(envelope.protocol_minor);
    writer.endObject();
    writer.key("type"); writer.string(type);
    writer.key("messageId"); if (!writeUuid(writer, envelope.message_id)) return false;
    writer.key("correlationId");
    if (envelope.has_correlation_id) {
        if (!writeUuid(writer, envelope.correlation_id)) return false;
    } else {
        writer.nullValue();
    }
    writer.key("boardId");
    if (!writeBase64(writer, envelope.board_id.bytes,
                     sizeof(envelope.board_id.bytes))) return false;
    writer.key("pairingCredentialId");
    if (!writeBase64(writer, envelope.pairing_credential_id.bytes,
                     sizeof(envelope.pairing_credential_id.bytes))) return false;
    writer.key("keyId"); writer.unsignedString(envelope.key_id);
    writer.key("epoch"); writer.unsignedString(envelope.epoch);
    writer.key("sequence"); writer.unsignedString(envelope.sequence);
    writer.key("sessionNonce");
    if (!writeBase64(writer, envelope.session_nonce.bytes,
                     sizeof(envelope.session_nonce.bytes))) return false;
    writer.key("sentAtMs"); writer.unsignedString(envelope.sent_at_ms);
    writer.key("expiresAtMs"); writer.unsignedString(envelope.expires_at_ms);
    writer.key("payload"); writer.beginObject();
    return true;
}

bool beginEnvelope(
    JsonWriter &writer,
    const LanOutboundEnvelope &envelope,
    const LanSessionIdentityStrings &identity
) {
    const char *type = messageTypeName(envelope.type);
    if (!identity.valid || type == nullptr ||
        envelope.protocol_minor > rangelink::protocol::kLanCurrentMinor ||
        envelope.sent_at_ms == 0 ||
        envelope.expires_at_ms < envelope.sent_at_ms ||
        core::fixedBytesAreZero(envelope.message_id) ||
        core::fixedBytesAreZero(envelope.board_id) ||
        core::fixedBytesAreZero(envelope.pairing_credential_id) ||
        core::fixedBytesAreZero(envelope.session_nonce)) return false;
    writer.beginObject();
    writer.key("protocol"); writer.beginObject();
    writer.key("major"); writer.unsignedNumber(2);
    writer.key("minor"); writer.unsignedNumber(envelope.protocol_minor);
    writer.endObject();
    writer.key("type"); writer.string(type);
    writer.key("messageId"); if (!writeUuid(writer, envelope.message_id)) return false;
    writer.key("correlationId");
    if (envelope.has_correlation_id) {
        if (!writeUuid(writer, envelope.correlation_id)) return false;
    } else {
        writer.nullValue();
    }
    writer.key("boardId");
    writer.string(reinterpret_cast<const uint8_t *>(identity.board_id), 22);
    writer.key("pairingCredentialId");
    writer.string(
        reinterpret_cast<const uint8_t *>(identity.pairing_credential_id), 22);
    writer.key("keyId"); writer.unsignedString(envelope.key_id);
    writer.key("epoch"); writer.unsignedString(envelope.epoch);
    writer.key("sequence"); writer.unsignedString(envelope.sequence);
    writer.key("sessionNonce");
    writer.string(reinterpret_cast<const uint8_t *>(identity.session_nonce), 22);
    writer.key("sentAtMs"); writer.unsignedString(envelope.sent_at_ms);
    writer.key("expiresAtMs"); writer.unsignedString(envelope.expires_at_ms);
    writer.key("payload"); writer.beginObject();
    return true;
}

LanStatus finishEnvelope(JsonWriter &writer, size_t &length) {
    writer.endObject();
    writer.endObject();
    return writer.finish(length) ? LanStatus::Ok : LanStatus::ResourceLimit;
}

bool writeRecordIdentity(
    JsonWriter &writer,
    const core::FixedBytes<16> &board_id,
    const PersistentRegistration &record,
    core::RequestId &record_id
) {
    if (makeLanRecordId(board_id, record.registration_id, record_id) !=
        LanStatus::Ok) return false;
    writer.key("recordId"); if (!writeUuid(writer, record_id)) return false;
    writer.key("registrationId");
    if (!writeBase64(writer, record.registration_id.bytes,
                     sizeof(record.registration_id.bytes))) return false;
    writer.key("deviceId");
    return writeBase64(writer, record.device_id.bytes,
                       sizeof(record.device_id.bytes));
}

bool writeRegistrationRecord(
    JsonWriter &writer,
    const PersistentState &state,
    const PersistentRegistration &record
) {
    if (!record.occupied || record.tombstone || record.deleted ||
        record.threshold_mm < 100 || record.threshold_mm > 30000 ||
        core::validateAlias(record.alias) != core::AliasStatus::Valid) return false;
    const char *state_name = registrationStateName(record.state, false);
    if (state_name == nullptr) return false;
    core::RequestId record_id = {};
    writer.beginObject();
    if (!writeRecordIdentity(writer, state.provisioning.board_id,
                             record, record_id)) return false;
    writer.key("fingerprint");
    if (!writeBase64(writer, record.identity_fingerprint.bytes,
                     sizeof(record.identity_fingerprint.bytes))) return false;
    writer.key("alias"); writer.string(record.alias.bytes, record.alias.byte_length);
    writer.key("aliasValidated"); writer.boolean(true);
    writer.key("state"); writer.string(state_name);
    writer.key("statusGeneration"); writer.unsignedString(record.status_generation);
    writer.key("credentialGeneration");
    writer.unsignedString(record.credential_generation);
    writer.key("boardRevision"); writer.unsignedString(record.status_generation);
    writer.key("policyRevision"); writer.unsignedString(record.policy_revision);
    writer.key("thresholdMm"); writer.unsignedNumber(record.threshold_mm);
    writer.key("updatedAtMs"); writer.unsignedString(record.updated_at_ms);
    writer.endObject();
    return true;
}

bool writeTombstone(
    JsonWriter &writer,
    const PersistentState &state,
    const PersistentRegistration &record
) {
    if (!record.occupied || !record.tombstone ||
        record.state != PersistentRegistrationState::Revoked ||
        record.credential_generation == 0) return false;
    core::RequestId record_id = {};
    writer.beginObject();
    if (!writeRecordIdentity(writer, state.provisioning.board_id,
                             record, record_id)) return false;
    writer.key("state"); writer.string(record.deleted ? "deleted" : "revoked");
    writer.key("tombstoneGeneration"); writer.unsignedString(record.status_generation);
    writer.key("credentialGeneration");
    writer.unsignedString(record.credential_generation);
    writer.key("boardRevision"); writer.unsignedString(record.status_generation);
    writer.key("revokedAtMs"); writer.unsignedString(record.updated_at_ms);
    writer.key("reasonCode");
    writer.string(record.deleted ? "ownerDeleted" : "ownerRevoked");
    writer.endObject();
    return true;
}

bool writeRequestIdentity(
    JsonWriter &writer,
    const core::RequestId &record_id,
    const core::FixedBytes<16> &registration_id,
    const core::DeviceId &device_id
) {
    writer.key("recordId"); if (!writeUuid(writer, record_id)) return false;
    writer.key("registrationId");
    if (!writeBase64(writer, registration_id.bytes,
                     sizeof(registration_id.bytes))) return false;
    writer.key("deviceId");
    return writeBase64(writer, device_id.bytes, sizeof(device_id.bytes));
}

bool writeRequestIdentity(
    JsonWriter &writer,
    const LanRecordIdentityStrings &identity
) {
    if (!identity.valid) return false;
    writer.key("recordId");
    writer.string(reinterpret_cast<const uint8_t *>(identity.record_id), 36);
    writer.key("registrationId");
    writer.string(reinterpret_cast<const uint8_t *>(identity.registration_id), 22);
    writer.key("deviceId");
    writer.string(reinterpret_cast<const uint8_t *>(identity.device_id), 22);
    return true;
}

bool writeSupportedProtocol(
    JsonWriter &writer,
    const LanSupportedProtocol &supported
) {
    if (supported.major != rangelink::protocol::kLanMajor ||
        supported.baseline_minor !=
            rangelink::protocol::kLanBaselineMinor ||
        supported.maximum_minor < supported.baseline_minor ||
        supported.maximum_minor > rangelink::protocol::kLanCurrentMinor ||
        (!supported.range_form && supported.maximum_minor !=
            rangelink::protocol::kLanBaselineMinor)) {
        return false;
    }
    writer.beginObject();
    writer.key("major"); writer.unsignedNumber(supported.major);
    if (supported.range_form) {
        writer.key("baselineMinor");
        writer.unsignedNumber(supported.baseline_minor);
        writer.key("maxMinor");
        writer.unsignedNumber(supported.maximum_minor);
    } else {
        writer.key("minor"); writer.unsignedNumber(supported.maximum_minor);
    }
    writer.endObject();
    return true;
}

const char *receiptOperationName(LanReceiptOperationKind kind) {
    switch (kind) {
        case LanReceiptOperationKind::RegistrationDecision:
            return "registration.decision";
        case LanReceiptOperationKind::ThresholdSet:
            return "threshold.set";
    }
    return nullptr;
}

const char *receiptDispositionName(LanReceiptDisposition disposition) {
    switch (disposition) {
        case LanReceiptDisposition::Applied:
            return rangelink::protocol::kLanReceiptDispositionApplied;
        case LanReceiptDisposition::NotApplied:
            return rangelink::protocol::kLanReceiptDispositionNotApplied;
        case LanReceiptDisposition::Conflict:
            return rangelink::protocol::kLanReceiptDispositionConflict;
    }
    return nullptr;
}

bool writeIntentReceipt(
    JsonWriter &writer,
    const LanReceiptResolution &receipt
) {
    const char *operation = receiptOperationName(
        receipt.intent.operation_kind);
    const char *disposition = receiptDispositionName(receipt.disposition);
    if (operation == nullptr || disposition == nullptr ||
        core::fixedBytesAreZero(receipt.intent.operation_id)) {
        return false;
    }
    uint8_t hash_aggregate = 0;
    for (size_t index = 0;
         index < sizeof(receipt.intent.operation_hash); ++index) {
        hash_aggregate = static_cast<uint8_t>(
            hash_aggregate | receipt.intent.operation_hash[index]);
    }
    if (hash_aggregate == 0) return false;
    writer.beginObject();
    writer.key("operationType"); writer.string(operation);
    writer.key("operationId");
    if (!writeUuid(writer, receipt.intent.operation_id)) return false;
    writer.key("operationHash");
    if (!writeBase64(writer, receipt.intent.operation_hash,
                     sizeof(receipt.intent.operation_hash))) return false;
    writer.key("disposition"); writer.string(disposition);
    writer.endObject();
    return true;
}

} // namespace

LanStatus serializePairingClaimResult(
    const LanOutboundEnvelope &envelope,
    const PairingClaimResult &result,
    const core::FixedBytes<16> &challenge_nonce,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::PairingClaimResult ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        envelope.key_id != result.key_id || envelope.epoch != 0 ||
        envelope.sequence != 0 || !envelope.has_correlation_id ||
        !core::fixedBytesEqual(envelope.pairing_credential_id,
                               result.pairing_credential_id) ||
        !core::fixedBytesEqual(envelope.session_nonce, challenge_nonce)) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("pairingCredentialId");
    if (!writeBase64(writer, result.pairing_credential_id.bytes, 16)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("pairingToken");
    if (!writeBase64(writer, result.pairing_token, 32)) return LanStatus::ResourceLimit;
    writer.key("keyId"); writer.unsignedString(result.key_id);
    writer.key("boardEpoch"); writer.unsignedString(result.board_epoch);
    writer.key("credentialGeneration");
    writer.unsignedString(result.credential_generation);
    writer.key("challengeNonce");
    if (!writeBase64(writer, challenge_nonce.bytes, 16)) return LanStatus::ResourceLimit;
    writer.key("claimedAtMs"); writer.unsignedString(result.claimed_at_ms);
    if (result.has_lan_resume) {
        if (result.lan_protocol_minor != 1 || result.receipt_epoch == 0 ||
            result.receipt_epoch != result.board_epoch) return LanStatus::InvalidArgument;
        writer.key("lanResume"); writer.beginObject();
        writer.key("receiptEpoch"); writer.unsignedString(result.receipt_epoch);
        writer.key("receiptGeneration"); writer.unsignedString(result.receipt_generation);
        writer.endObject();
    }
    return finishEnvelope(writer, length);
}

LanStatus serializeHelloResult(
    const LanOutboundEnvelope &envelope,
    const core::FixedBytes<16> &challenge_nonce,
    uint64_t board_revision,
    uint64_t pairing_credential_generation,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    LanHelloResultNegotiation negotiation = {};
    negotiation.supported_protocol.range_form = false;
    negotiation.supported_protocol.major = rangelink::protocol::kLanMajor;
    negotiation.supported_protocol.baseline_minor =
        rangelink::protocol::kLanBaselineMinor;
    negotiation.supported_protocol.maximum_minor =
        rangelink::protocol::kLanBaselineMinor;
    return serializeHelloResultNegotiated(
        envelope, challenge_nonce, board_revision,
        pairing_credential_generation, negotiation,
        output, capacity, length);
}

LanStatus serializeHelloResultNegotiated(
    const LanOutboundEnvelope &envelope,
    const core::FixedBytes<16> &challenge_nonce,
    uint64_t board_revision,
    uint64_t pairing_credential_generation,
    const LanHelloResultNegotiation &negotiation,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    const bool transition_control =
        negotiation.has_upgrade_transition;
    const LanUpgradeTransitionDescriptor &transition =
        negotiation.upgrade_transition;
    if (envelope.type != LanMessageType::HelloResult ||
        !envelope.has_correlation_id || envelope.key_id == 0 ||
        envelope.epoch == 0 || board_revision == 0 ||
        (transition_control
             ? envelope.sequence != rangelink::protocol::kLanControlSequence
             : envelope.sequence == rangelink::protocol::kLanControlSequence) ||
        pairing_credential_generation == 0 ||
        negotiation.supported_protocol.major !=
            rangelink::protocol::kLanMajor ||
        negotiation.supported_protocol.range_form !=
            negotiation.has_selected_protocol ||
        (negotiation.supported_protocol.range_form
             ? negotiation.receipt_epoch == 0 ||
                   negotiation.receipt_epoch != envelope.epoch
             : negotiation.receipt_epoch != 0) ||
        (!negotiation.supported_protocol.range_form &&
         envelope.protocol_minor !=
            rangelink::protocol::kLanBaselineMinor) ||
        (!transition_control &&
         envelope.protocol_minor ==
             rangelink::protocol::kLanBaselineMinor &&
         negotiation.supported_protocol.range_form) ||
        (negotiation.has_selected_protocol &&
         (negotiation.selected_minor <
              negotiation.supported_protocol.baseline_minor ||
          negotiation.selected_minor >
              negotiation.supported_protocol.maximum_minor)) ||
        (envelope.protocol_minor == rangelink::protocol::kLanCurrentMinor &&
         (!negotiation.has_selected_protocol ||
          !negotiation.supported_protocol.range_form ||
          negotiation.selected_minor !=
              rangelink::protocol::kLanCurrentMinor)) ||
        (transition_control &&
         (!transition.valid ||
          core::fixedBytesAreZero(transition.transition_id) ||
          bytesAreZero(transition.transition_hash,
                       sizeof(transition.transition_hash)) ||
          transition.controller_epoch == 0 ||
          transition.controller_generation == 0 ||
          transition.board_epoch != envelope.epoch ||
          transition.key_id != envelope.key_id ||
          transition.credential_generation !=
              pairing_credential_generation ||
          transition.receipt_epoch != negotiation.receipt_epoch ||
          transition.receipt_epoch != envelope.epoch ||
          transition.baseline_minor !=
              rangelink::protocol::kLanBaselineMinor ||
          transition.target_minor !=
              rangelink::protocol::kLanCurrentMinor ||
          negotiation.selected_minor != transition.target_minor ||
          (negotiation.transition_state !=
               LanMinorTransitionState::PreparedTarget &&
           negotiation.transition_state !=
               LanMinorTransitionState::ActiveTarget) ||
          (envelope.protocol_minor ==
               rangelink::protocol::kLanCurrentMinor &&
           negotiation.transition_state !=
               LanMinorTransitionState::ActiveTarget))) ||
        (!transition_control &&
         negotiation.transition_state !=
             LanMinorTransitionState::ActiveBaseline)) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("pairingCredentialId");
    if (!writeBase64(writer, envelope.pairing_credential_id.bytes, 16)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("challengeNonce");
    if (!writeBase64(writer, challenge_nonce.bytes, 16)) return LanStatus::ResourceLimit;
    writer.key("pairingAuthenticated"); writer.boolean(true);
    writer.key("boardEpoch"); writer.unsignedString(envelope.epoch);
    writer.key("boardRevision"); writer.unsignedString(board_revision);
    writer.key("credentialGeneration");
    writer.unsignedString(pairing_credential_generation);
    writer.key("supportedProtocol");
    if (!writeSupportedProtocol(writer,
                                negotiation.supported_protocol)) {
        return LanStatus::InvalidArgument;
    }
    if (negotiation.has_selected_protocol) {
        writer.key("selectedProtocol"); writer.beginObject();
        writer.key("major");
        writer.unsignedNumber(rangelink::protocol::kLanMajor);
        writer.key("minor");
        writer.unsignedNumber(negotiation.selected_minor);
        writer.endObject();
        writer.key("receiptEpoch");
        writer.unsignedString(negotiation.receipt_epoch);
    }
    if (transition_control) {
        writer.key("transitionId");
        if (!writeUuid(writer, transition.transition_id)) {
            return LanStatus::ResourceLimit;
        }
        writer.key("transitionHash");
        if (!writeBase64(writer, transition.transition_hash,
                         sizeof(transition.transition_hash))) {
            return LanStatus::ResourceLimit;
        }
        writer.key("controllerEpoch");
        writer.unsignedString(transition.controller_epoch);
        writer.key("controllerGeneration");
        writer.unsignedString(transition.controller_generation);
        writer.key("transitionState");
        writer.string(negotiation.transition_state ==
                LanMinorTransitionState::PreparedTarget
            ? rangelink::protocol::kLanTransitionPreparedTarget
            : rangelink::protocol::kLanTransitionActiveTarget);
    }
    return finishEnvelope(writer, length);
}

LanStatus serializeSnapshot(
    const LanOutboundEnvelope &envelope,
    const PersistentState &state,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    return serializeSnapshotWithReceipts(
        envelope, state, nullptr, output, capacity, length);
}

LanStatus serializeSnapshotWithReceipts(
    const LanOutboundEnvelope &envelope,
    const PersistentState &state,
    const LanSnapshotReceipts *receipts,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::Snapshot || state.board_revision == 0 ||
        !core::fixedBytesEqual(envelope.board_id,
                               state.provisioning.board_id) ||
        (envelope.protocol_minor == rangelink::protocol::kLanCurrentMinor) !=
            (receipts != nullptr) ||
        (receipts != nullptr &&
         (receipts->receipt_epoch == 0 ||
          receipts->receipt_epoch != envelope.epoch ||
          receipts->receipt_generation == 0 ||
          receipts->receipt_count >
              kProductionLanMaximumReconcileIntents))) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("boardRevision"); writer.unsignedString(state.board_revision);
    // This aggregate revision must never roll back when the record with the
    // largest per-record policy is deleted. Board revision is monotonic and is
    // always at least every persisted record policy revision.
    writer.key("policyRevision"); writer.unsignedString(state.board_revision);
    writer.key("registrations"); writer.beginArray();
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        const PersistentRegistration &record = state.registrations[index];
        if (record.occupied && !record.tombstone &&
            !writeRegistrationRecord(writer, state, record)) {
            return LanStatus::InvalidState;
        }
    }
    writer.endArray();
    writer.key("revocationTombstones"); writer.beginArray();
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        const PersistentRegistration &record = state.registrations[index];
        if (record.occupied && record.tombstone &&
            !writeTombstone(writer, state, record)) {
            return LanStatus::InvalidState;
        }
    }
    writer.endArray();
    if (receipts != nullptr) {
        writer.key("receiptEpoch");
        writer.unsignedString(receipts->receipt_epoch);
        writer.key("receiptGeneration");
        writer.unsignedString(receipts->receipt_generation);
        writer.key("intentReceipts"); writer.beginArray();
        for (size_t index = 0; index < receipts->receipt_count; ++index) {
            if (!writeIntentReceipt(writer, receipts->receipts[index])) {
                return LanStatus::InvalidArgument;
            }
        }
        writer.endArray();
    }
    return finishEnvelope(writer, length);
}

LanStatus serializeRegistrationResult(
    const LanOutboundEnvelope &envelope,
    const LanRegistrationDecisionRequest &request,
    const LanControlOutcome &outcome,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    const char *state_name = registrationStateName(outcome.state, outcome.deleted);
    if (envelope.type != LanMessageType::RegistrationResult ||
        !envelope.has_correlation_id || state_name == nullptr) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope) ||
        !writeRequestIdentity(writer, request.record_id,
                              request.registration_id, request.device_id)) {
        return LanStatus::InvalidArgument;
    }
    writer.key("decisionId"); if (!writeUuid(writer, request.decision_id)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("state"); writer.string(state_name);
    writer.key("statusGeneration"); writer.unsignedString(outcome.status_generation);
    writer.key("credentialGeneration");
    writer.unsignedString(outcome.credential_generation);
    writer.key("boardRevision"); writer.unsignedString(outcome.board_revision);
    writer.key("policyRevision"); writer.unsignedString(outcome.policy_revision);
    return finishEnvelope(writer, length);
}

LanStatus serializeThresholdResult(
    const LanOutboundEnvelope &envelope,
    const LanThresholdSetRequest &request,
    const LanControlOutcome &outcome,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::ThresholdResult ||
        !envelope.has_correlation_id || outcome.threshold_mm < 100 ||
        outcome.threshold_mm > 30000) return LanStatus::InvalidArgument;
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope) ||
        !writeRequestIdentity(writer, request.record_id,
                              request.registration_id, request.device_id)) {
        return LanStatus::InvalidArgument;
    }
    writer.key("requestId"); if (!writeUuid(writer, request.request_id)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("thresholdMm"); writer.unsignedNumber(outcome.threshold_mm);
    writer.key("statusGeneration"); writer.unsignedString(outcome.status_generation);
    writer.key("boardRevision"); writer.unsignedString(outcome.board_revision);
    writer.key("policyRevision"); writer.unsignedString(outcome.policy_revision);
    return finishEnvelope(writer, length);
}

namespace {
void writeRangingFields(JsonWriter &writer, const LanRangingEventPayload &event,
                        bool transition) {
    writer.key("credentialGeneration");
    writer.unsignedString(event.credential_generation);
    writer.key("statusGeneration"); writer.unsignedString(event.status_generation);
    writer.key("boardRevision"); writer.unsignedString(event.board_revision);
    writer.key("policyRevision"); writer.unsignedString(event.policy_revision);
    if (transition) {
        writer.key("state"); writer.string(event.present ? "present" : "notPresent");
    } else {
        writer.key("sampleSequence"); writer.unsignedString(event.sample_sequence);
    }
    writer.key("distanceMm"); writer.signedNumber(event.distance_mm);
    writer.key("quality"); writer.unsignedNumber(event.quality);
    writer.key("qualityValid"); writer.boolean(true);
    writer.key("securityMode"); writer.string("productionProvisionedSts");
    writer.key("authenticated"); writer.boolean(true);
    writer.key("measuredAtMs"); writer.unsignedString(event.measured_at_ms);
}
} // namespace

LanStatus serializeRangingEvent(
    const LanOutboundEnvelope &envelope,
    const LanRangingEventPayload &event,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    const bool transition = envelope.type == LanMessageType::PresenceChanged;
    if ((!transition && envelope.type != LanMessageType::RangingSample) ||
        event.credential_generation == 0 || event.status_generation == 0 ||
        event.board_revision == 0 || event.policy_revision == 0 ||
        event.sample_sequence == 0 || event.distance_mm < -1000 ||
        event.distance_mm > 99000 ||
        event.measured_at_ms == 0) return LanStatus::InvalidArgument;
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope) ||
        !writeRequestIdentity(writer, event.record_id,
                              event.registration_id, event.device_id)) {
        return LanStatus::InvalidArgument;
    }
    if (transition) {
        writer.key("eventId"); if (!writeUuid(writer, event.event_id)) {
            return LanStatus::ResourceLimit;
        }
    }
    writeRangingFields(writer, event, transition);
    return finishEnvelope(writer, length);
}

LanStatus serializeRangingEvent(
    const LanOutboundEnvelope &envelope,
    const LanRangingEventPayload &event,
    const LanSessionIdentityStrings &session_identity,
    const LanRecordIdentityStrings &record_identity,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    const bool transition = envelope.type == LanMessageType::PresenceChanged;
    if ((!transition && envelope.type != LanMessageType::RangingSample) ||
        event.credential_generation == 0 || event.status_generation == 0 ||
        event.board_revision == 0 || event.policy_revision == 0 ||
        event.sample_sequence == 0 || event.distance_mm < -1000 ||
        event.distance_mm > 99000 ||
        event.measured_at_ms == 0) return LanStatus::InvalidArgument;
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope, session_identity) ||
        !writeRequestIdentity(writer, record_identity)) {
        return LanStatus::InvalidArgument;
    }
    if (transition) {
        writer.key("eventId"); if (!writeUuid(writer, event.event_id)) {
            return LanStatus::ResourceLimit;
        }
    }
    writeRangingFields(writer, event, transition);
    return finishEnvelope(writer, length);
}

LanStatus serializeRangingBatch(
    const LanOutboundEnvelope &envelope,
    const LanSessionIdentityStrings &session_identity,
    const LanRangingBatchItem *items, size_t count,
    uint8_t *output, size_t capacity, size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::RangingBatch || items == nullptr ||
        count == 0 || count > kPersistentRegistrationCapacity) return LanStatus::InvalidArgument;
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope, session_identity)) return LanStatus::InvalidArgument;
    writer.key("samples"); writer.beginArray();
    uint8_t seen = 0;
    for (size_t index = 0; index < count; ++index) {
        const LanRangingBatchItem &item = items[index];
        if (item.sample == nullptr || item.registration == nullptr ||
            item.identity == nullptr || !item.identity->valid ||
            !productionUwbDistanceMeasurementValid(*item.sample) ||
            item.sample->record_index >= kPersistentRegistrationCapacity ||
            item.sample->observed_epoch_ms == 0 || item.sample_sequence == 0) {
            return LanStatus::InvalidArgument;
        }
        const uint8_t bit = static_cast<uint8_t>(1U << item.sample->record_index);
        if ((seen & bit) != 0) return LanStatus::DuplicateField;
        seen |= bit;
        const PersistentRegistration &record = *item.registration;
        if (!record.occupied || record.deleted || record.tombstone ||
            record.state != PersistentRegistrationState::Approved ||
            record.credential_generation == 0 || record.status_generation == 0 ||
            record.policy_revision == 0 ||
            item.sample->status_generation != record.status_generation ||
            item.sample->policy_revision != record.policy_revision ||
            !core::fixedBytesEqual(item.sample->registration_id, record.registration_id) ||
            !core::fixedBytesEqual(item.sample->device_id, record.device_id)) return LanStatus::InvalidArgument;
        LanRangingEventPayload payload = {};
        payload.credential_generation = record.credential_generation;
        payload.status_generation = record.status_generation;
        payload.board_revision = record.status_generation;
        payload.policy_revision = record.policy_revision;
        payload.sample_sequence = item.sample_sequence;
        payload.distance_mm = item.sample->distance_mm;
        payload.quality = item.sample->quality <= 0 ? 0 :
            item.sample->quality >= 100 ? 100 : static_cast<uint8_t>(item.sample->quality);
        payload.measured_at_ms = item.sample->observed_epoch_ms;
        writer.beginObject();
        if (!writeRequestIdentity(writer, *item.identity)) return LanStatus::InvalidArgument;
        writeRangingFields(writer, payload, false);
        writer.endObject();
    }
    writer.endArray();
    return finishEnvelope(writer, length);
}

LanStatus serializeHeartbeat(
    const LanOutboundEnvelope &envelope,
    uint64_t board_revision,
    uint64_t uptime_ms,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::Heartbeat || board_revision == 0) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("boardRevision"); writer.unsignedString(board_revision);
    writer.key("uptimeMs"); writer.unsignedString(uptime_ms);
    return finishEnvelope(writer, length);
}

LanStatus serializeControllerRotationResult(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &rotation_id,
    const uint8_t rotation_hash[32],
    const ControllerCredentialAuthority &active,
    ControllerRotationPhase phase,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    const bool result_type =
        envelope.type == LanMessageType::ControllerRotatePrepareResult ||
        envelope.type == LanMessageType::ControllerRotateProveResult ||
        envelope.type == LanMessageType::ControllerRotateCommitResult;
    const char *state = nullptr;
    switch (phase) {
        case ControllerRotationPhase::Prepared: state = "PREPARED"; break;
        case ControllerRotationPhase::NewProven: state = "NEW_PROVEN"; break;
        case ControllerRotationPhase::Committed:
            state = "COMMIT_REBOOT_REQUIRED";
            break;
        case ControllerRotationPhase::Finalized: state = "FINALIZED"; break;
        case ControllerRotationPhase::PhysicalCommitted:
        case ControllerRotationPhase::Stable: break;
    }
    if (!result_type || !envelope.has_correlation_id || state == nullptr ||
        rotation_hash == nullptr || core::fixedBytesAreZero(rotation_id) ||
        active.key_id == 0 || active.generation == 0) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("rotationId");
    if (!writeUuid(writer, rotation_id)) return LanStatus::ResourceLimit;
    writer.key("rotationHash");
    if (!writeBase64(writer, rotation_hash, 32)) return LanStatus::ResourceLimit;
    writer.key("activeCredentialId");
    if (!writeBase64(writer, active.credential_id, 16)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("activeKeyId"); writer.unsignedString(active.key_id);
    writer.key("activeGeneration"); writer.unsignedString(active.generation);
    writer.key("rotationState"); writer.string(state);
    writer.key("rebootRequired");
    writer.boolean(phase == ControllerRotationPhase::Committed);
    return finishEnvelope(writer, length);
}

LanStatus serializeTlsIdentityRotationResult(
    const LanOutboundEnvelope &envelope,
    const TlsIdentityRotationRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    const bool result_type =
        envelope.type == LanMessageType::TlsRotateStageResult ||
        envelope.type == LanMessageType::TlsRotateProbeResult ||
        envelope.type == LanMessageType::TlsRotateActivateResult ||
        envelope.type == LanMessageType::TlsRotateFinalizeResult;
    const char *state = nullptr;
    switch (record.phase) {
        case TlsIdentityRotationPhase::StagedNew:
            state = "STAGED_NEW"; break;
        case TlsIdentityRotationPhase::ProbeNew:
            state = "PROBE_NEW"; break;
        case TlsIdentityRotationPhase::NewAuthenticated:
            state = "NEW_AUTHENTICATED"; break;
        case TlsIdentityRotationPhase::GraceOld:
            state = "GRACE_OLD"; break;
        case TlsIdentityRotationPhase::Finalized:
            state = "FINALIZED"; break;
        case TlsIdentityRotationPhase::ActiveOld: break;
    }
    const TlsIdentityDescriptor &candidate =
        record.phase == TlsIdentityRotationPhase::GraceOld ||
        record.phase == TlsIdentityRotationPhase::Finalized
            ? record.active : record.prepared;
    const uint8_t *rotation_id =
        record.phase == TlsIdentityRotationPhase::Finalized
            ? record.terminal_rotation_id : record.rotation_id;
    const uint8_t *rotation_hash =
        record.phase == TlsIdentityRotationPhase::Finalized
            ? record.terminal_rotation_hash : record.rotation_hash;
    if (!result_type || !envelope.has_correlation_id || state == nullptr ||
        !tlsIdentityRotationRecordValid(record) ||
        candidate.generation == 0) {
        return LanStatus::InvalidArgument;
    }
    core::RequestId rotation = {};
    memcpy(rotation.bytes, rotation_id, sizeof(rotation.bytes));
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("rotationId");
    if (!writeUuid(writer, rotation)) return LanStatus::ResourceLimit;
    writer.key("rotationHash");
    if (!writeBase64(writer, rotation_hash, 32)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("activeGeneration");
    writer.unsignedString(record.active.generation);
    writer.key("candidateGeneration");
    writer.unsignedString(candidate.generation);
    writer.key("candidateCertificateSha256");
    if (!writeBase64(writer, candidate.certificate_sha256, 32)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("candidateSpkiSha256");
    if (!writeBase64(writer, candidate.spki_sha256, 32)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("rotationState"); writer.string(state);
    writer.key("rebootRequired");
    writer.boolean(record.phase == TlsIdentityRotationPhase::ProbeNew ||
                   record.phase == TlsIdentityRotationPhase::GraceOld);
    return finishEnvelope(writer, length);
}

LanStatus serializeOwnerRecoveryChallengeResult(
    const LanOutboundEnvelope &envelope,
    const core::FixedBytes<16> &challenge_request_nonce,
    const OwnerRecoveryRecord &window,
    const ControllerCredentialAuthority &current_controller,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::OwnerRecoveryChallengeResult ||
        !envelope.has_correlation_id ||
        core::fixedBytesAreZero(challenge_request_nonce) ||
        !ownerRecoveryRecordValid(window) ||
        window.phase != OwnerRecoveryPhase::WindowOpen ||
        current_controller.key_id == UINT32_MAX ||
        current_controller.generation == UINT64_MAX) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("challengeRequestNonce");
    if (!writeBase64(writer, challenge_request_nonce.bytes,
                     sizeof(challenge_request_nonce.bytes))) {
        return LanStatus::ResourceLimit;
    }
    writer.key("windowGeneration");
    writer.unsignedString(window.window_generation);
    writer.key("challengeNonce");
    if (!writeBase64(writer, window.challenge_nonce,
                     sizeof(window.challenge_nonce))) {
        return LanStatus::ResourceLimit;
    }
    writer.key("priorBoardEpoch");
    writer.unsignedString(window.prior_board_epoch);
    writer.key("nextBoardEpoch");
    writer.unsignedString(window.prior_board_epoch + 1U);
    writer.key("priorControllerEpoch");
    writer.unsignedString(window.prior_controller_epoch);
    writer.key("nextControllerEpoch");
    writer.unsignedString(window.prior_controller_epoch + 1U);
    writer.key("minimumCandidateKeyId");
    writer.unsignedString(static_cast<uint64_t>(current_controller.key_id) + 1U);
    writer.key("candidateGeneration");
    writer.unsignedString(current_controller.generation + 1U);
    return finishEnvelope(writer, length);
}

LanStatus serializeOwnerRecoveryAuthorizeResult(
    const LanOutboundEnvelope &envelope,
    const OwnerRecoveryRecord &authorized,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::OwnerRecoveryAuthorizeResult ||
        !envelope.has_correlation_id ||
        !ownerRecoveryRecordValid(authorized) ||
        authorized.phase != OwnerRecoveryPhase::Authorized) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("requestDigest");
    if (!writeBase64(writer, authorized.request_digest,
                     sizeof(authorized.request_digest))) {
        return LanStatus::ResourceLimit;
    }
    writer.key("activeCredentialId");
    if (!writeBase64(writer, authorized.candidate.credential_id,
                     sizeof(authorized.candidate.credential_id))) {
        return LanStatus::ResourceLimit;
    }
    writer.key("activeKeyId");
    writer.unsignedString(authorized.candidate.key_id);
    writer.key("activeGeneration");
    writer.unsignedString(authorized.candidate.generation);
    writer.key("boardEpoch");
    writer.unsignedString(authorized.next_board_epoch);
    writer.key("controllerEpoch");
    writer.unsignedString(authorized.next_controller_epoch);
    writer.key("recoveryState");
    writer.string("AUTHORIZED_REBOOT_REQUIRED");
    writer.key("rebootRequired");
    writer.boolean(true);
    return finishEnvelope(writer, length);
}

LanStatus serializeLanError(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &failed_message_id,
    const char *error_code,
    bool retryable,
    const char *safe_detail,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::Error ||
        !envelope.has_correlation_id || error_code == nullptr ||
        safe_detail == nullptr || strlen(error_code) > 64 ||
        strlen(safe_detail) > 192 ||
        !core::fixedBytesEqual(envelope.correlation_id, failed_message_id)) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) return LanStatus::InvalidArgument;
    writer.key("failedMessageId"); if (!writeUuid(writer, failed_message_id)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("errorCode"); writer.string(error_code);
    writer.key("retryable"); writer.boolean(retryable);
    writer.key("safeDetail"); writer.string(safe_detail);
    return finishEnvelope(writer, length);
}

LanStatus serializeMigrationReady(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &campaign_operation_id,
    const core::RequestId &attempt_operation_id,
    uint16_t maximum_chunk_bytes,
    bool transfer_required,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::MigrationReady ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        !envelope.has_correlation_id ||
        !core::fixedBytesEqual(
            envelope.correlation_id, attempt_operation_id) ||
        core::fixedBytesAreZero(campaign_operation_id) ||
        core::fixedBytesAreZero(attempt_operation_id) ||
        maximum_chunk_bytes == 0 ||
        maximum_chunk_bytes > kRole1MigrationMaximumChunkBytes) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) {
        return LanStatus::InvalidArgument;
    }
    writer.key("campaignOperationId");
    if (!writeUuid(writer, campaign_operation_id)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("attemptOperationId");
    if (!writeUuid(writer, attempt_operation_id)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("requiredOffset"); writer.unsignedString(0);
    writer.key("maximumChunkBytes");
    writer.unsignedNumber(maximum_chunk_bytes);
    writer.key("transferRequired"); writer.boolean(transfer_required);
    return finishEnvelope(writer, length);
}

LanStatus serializeMigrationResult(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &campaign_operation_id,
    const Role1MigrationTerminalResult &result,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    const bool streamed = result.completion_provenance ==
        Role1MigrationCompletionProvenance::Streamed;
    const bool full_readback = result.completion_provenance ==
        Role1MigrationCompletionProvenance::FullReadbackRecovery;
    const bool previously_completed = result.completion_provenance ==
        Role1MigrationCompletionProvenance::PreviouslyCompleted;
    const bool byte_counts_valid = result.expected_image_bytes != 0 &&
        ((streamed &&
          result.received_image_bytes == result.expected_image_bytes) ||
         ((full_readback || previously_completed) &&
          result.received_image_bytes == 0));
    const bool recovery_projection_valid =
        result.recovered_from_full_readback == full_readback;
    if (envelope.type != LanMessageType::MigrationResult ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        !envelope.has_correlation_id ||
        !core::fixedBytesEqual(
            envelope.correlation_id, result.operation_id) ||
        core::fixedBytesAreZero(campaign_operation_id) ||
        core::fixedBytesAreZero(result.operation_id) ||
        result.status != Role1MigrationRuntimeStatus::Completed ||
        !byte_counts_valid || !recovery_projection_valid) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) {
        return LanStatus::InvalidArgument;
    }
    writer.key("campaignOperationId");
    if (!writeUuid(writer, campaign_operation_id)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("attemptOperationId");
    if (!writeUuid(writer, result.operation_id)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("status"); writer.string("completed");
    writer.key("expectedImageBytes");
    writer.unsignedString(result.expected_image_bytes);
    writer.key("receivedImageBytes");
    writer.unsignedString(result.received_image_bytes);
    writer.key("completionProvenance");
    writer.string(streamed ? "streamed" :
        (full_readback ? "fullReadbackRecovery" :
                         "previouslyCompleted"));
    writer.key("recoveredFromFullReadback");
    writer.boolean(full_readback);
    return finishEnvelope(writer, length);
}

LanStatus serializeMigrationCutoverResult(
    const LanOutboundEnvelope &envelope,
    const core::RequestId &campaign_operation_id,
    bool already_staged,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    if (envelope.type != LanMessageType::MigrationCutoverResult ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        !envelope.has_correlation_id ||
        core::fixedBytesAreZero(campaign_operation_id)) {
        return LanStatus::InvalidArgument;
    }
    JsonWriter writer(output, capacity);
    if (!beginEnvelope(writer, envelope)) {
        return LanStatus::InvalidArgument;
    }
    writer.key("campaignOperationId");
    if (!writeUuid(writer, campaign_operation_id)) {
        return LanStatus::ResourceLimit;
    }
    writer.key("status");
    writer.string(already_staged ? "alreadyStaged" : "staged");
    return finishEnvelope(writer, length);
}

} // namespace production
} // namespace rangelink
