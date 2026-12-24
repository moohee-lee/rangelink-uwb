#include "test_support.h"

#include <string.h>

#include "rangelink_production/lan_protocol.h"
#include "rangelink_production/lan_serialization.h"
#include "rangelink_production/role1_migration_runtime.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

LanOutboundEnvelope outboundEnvelope(LanMessageType type, uint8_t seed) {
    LanOutboundEnvelope envelope = {};
    envelope.type = type;
    envelope.message_id = fixedValue<RequestId>(seed);
    envelope.has_correlation_id = false;
    envelope.board_id = fixedValue<FixedBytes<16>>(3);
    envelope.pairing_credential_id = fixedValue<FixedBytes<16>>(7);
    envelope.key_id = 2;
    envelope.epoch = 91;
    envelope.sequence = 12;
    envelope.session_nonce = fixedValue<FixedBytes<16>>(11);
    envelope.sent_at_ms = 1700000000000ULL;
    envelope.expires_at_ms = 1700000030000ULL;
    return envelope;
}

void fillSnapshotState(PersistentState &state) {
    initializeEmptyState(state, 91);
    state.board_revision = 12;
    state.provisioning.board_id = fixedValue<FixedBytes<16>>(3);

    PersistentRegistration &approved = state.registrations[0];
    approved.occupied = true;
    approved.state = PersistentRegistrationState::Approved;
    approved.device_id = fixedValue<DeviceId>(17);
    approved.registration_id = fixedValue<FixedBytes<16>>(19);
    approved.identity_fingerprint = fixedValue<PublicKeyFingerprint>(23);
    approved.alias = validAlias("현관 단말");
    approved.status_generation = 10;
    approved.credential_generation = 4;
    approved.policy_revision = 3;
    approved.threshold_mm = 1800;
    approved.updated_at_ms = 1699999999000ULL;

    PersistentRegistration &deleted = state.registrations[1];
    deleted.occupied = true;
    deleted.tombstone = true;
    deleted.deleted = true;
    deleted.state = PersistentRegistrationState::Revoked;
    deleted.device_id = fixedValue<DeviceId>(31);
    deleted.registration_id = fixedValue<FixedBytes<16>>(37);
    deleted.status_generation = 11;
    deleted.credential_generation = 8;
    deleted.updated_at_ms = 1699999999500ULL;
}

} // namespace

bool testLanSerializationRoundTripAndBounds() {
    PersistentState state = {};
    fillSnapshotState(state);
    LanOutboundEnvelope envelope = outboundEnvelope(LanMessageType::Snapshot, 41);

    uint8_t json[8192] = {};
    size_t length = 0;
    RL_CHECK_EQ(serializeSnapshot(envelope, state, json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK(length != 0 && length < sizeof(json));
    RL_CHECK(json[length] == 0);

    LanEnvelope parsed = {};
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.type, LanMessageType::Snapshot);
    RL_CHECK(fixedBytesEqual(parsed.board_id, state.provisioning.board_id));
    RL_CHECK(strstr(reinterpret_cast<const char *>(json), "현관 단말") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"state\":\"approved\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"state\":\"deleted\"") != nullptr);

    RequestId record_id = {};
    RL_CHECK_EQ(makeLanRecordId(state.provisioning.board_id,
                                state.registrations[0].registration_id,
                                record_id), LanStatus::Ok);
    char record_uuid[37] = {};
    RL_CHECK_EQ(formatLowercaseUuid(record_id, record_uuid), LanStatus::Ok);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json), record_uuid) != nullptr);

    // LAN 2.1 snapshots retain the same bounded state arrays and append the
    // exact request-ordered receipt vector inside the existing 12 KiB arena.
    envelope.protocol_minor = 1;
    LanSnapshotReceipts receipts = {};
    receipts.receipt_epoch = 91;
    receipts.receipt_generation = 17;
    receipts.receipt_count = 2;
    receipts.receipts[0].intent.operation_kind =
        LanReceiptOperationKind::RegistrationDecision;
    receipts.receipts[0].intent.operation_id = fixedValue<RequestId>(51);
    memset(receipts.receipts[0].intent.operation_hash, 0xA1, 32);
    receipts.receipts[0].disposition = LanReceiptDisposition::Applied;
    receipts.receipts[1].intent.operation_kind =
        LanReceiptOperationKind::ThresholdSet;
    receipts.receipts[1].intent.operation_id = fixedValue<RequestId>(52);
    memset(receipts.receipts[1].intent.operation_hash, 0xB2, 32);
    receipts.receipts[1].disposition = LanReceiptDisposition::NotApplied;
    RL_CHECK_EQ(serializeSnapshotWithReceipts(
                    envelope, state, &receipts, json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK(length <= rangelink::protocol::kLanMaxCanonicalSnapshotMinor1Bytes);
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.protocol_minor, 1U);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"receiptEpoch\":\"91\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"disposition\":\"notApplied\"") != nullptr);
    receipts.receipt_epoch = envelope.epoch + 1U;
    RL_CHECK_EQ(serializeSnapshotWithReceipts(
                    envelope, state, &receipts, json, sizeof(json), length),
                LanStatus::InvalidArgument);
    receipts.receipt_epoch = envelope.epoch;

    envelope = outboundEnvelope(LanMessageType::HelloResult, 42);
    envelope.protocol_minor = 0;
    envelope.sequence = rangelink::protocol::kLanControlSequence;
    envelope.has_correlation_id = true;
    envelope.correlation_id = fixedValue<RequestId>(40);
    LanHelloResultNegotiation negotiation = {};
    negotiation.supported_protocol.range_form = true;
    negotiation.supported_protocol.major = 2;
    negotiation.supported_protocol.baseline_minor = 0;
    negotiation.supported_protocol.maximum_minor = 1;
    negotiation.has_selected_protocol = true;
    negotiation.selected_minor = 1;
    negotiation.receipt_epoch = envelope.epoch;
    negotiation.has_upgrade_transition = true;
    negotiation.upgrade_transition.valid = true;
    negotiation.upgrade_transition.transition_id =
        fixedValue<RequestId>(60);
    memset(negotiation.upgrade_transition.transition_hash, 0xC3,
           sizeof(negotiation.upgrade_transition.transition_hash));
    negotiation.upgrade_transition.controller_epoch = 5;
    negotiation.upgrade_transition.controller_generation = 6;
    negotiation.upgrade_transition.board_epoch = envelope.epoch;
    negotiation.upgrade_transition.key_id = envelope.key_id;
    negotiation.upgrade_transition.credential_generation = 2;
    negotiation.upgrade_transition.receipt_epoch = envelope.epoch;
    negotiation.upgrade_transition.baseline_minor = 0;
    negotiation.upgrade_transition.target_minor = 1;
    negotiation.transition_state = LanMinorTransitionState::PreparedTarget;
    RL_CHECK_EQ(serializeHelloResultNegotiated(
                    envelope, envelope.session_nonce, state.board_revision,
                    2, negotiation, json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK(length <= rangelink::protocol::
        kLanMaxCanonicalControlHelloResultMinor0Bytes);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"selectedProtocol\":{\"major\":2,\"minor\":1}") !=
             nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"receiptEpoch\":\"91\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"transitionState\":\"PREPARED_TARGET\"") !=
             nullptr);
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.sequence, rangelink::protocol::kLanControlSequence);

    negotiation.transition_state = LanMinorTransitionState::ActiveTarget;
    RL_CHECK_EQ(serializeHelloResultNegotiated(
                    envelope, envelope.session_nonce, state.board_revision,
                    2, negotiation, json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"transitionState\":\"ACTIVE_TARGET\"") != nullptr);

    // C3 alone advances PREPARED_TARGET to ACTIVE_TARGET and likewise stays
    // on the sequence-zero control plane.
    envelope.protocol_minor = 1;
    RL_CHECK_EQ(serializeHelloResultNegotiated(
                    envelope, envelope.session_nonce, state.board_revision,
                    2, negotiation, json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK(length <= rangelink::protocol::
        kLanMaxCanonicalControlHelloResultMinor1Bytes);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"transitionState\":\"ACTIVE_TARGET\"") != nullptr);

    // C4 is an ordinary 2.1 application hello result at a non-zero replay
    // sequence and carries no transition-control fields.
    envelope.sequence = 42;
    negotiation.has_upgrade_transition = false;
    memset(&negotiation.upgrade_transition, 0,
           sizeof(negotiation.upgrade_transition));
    negotiation.transition_state = LanMinorTransitionState::ActiveBaseline;
    RL_CHECK_EQ(serializeHelloResultNegotiated(
                    envelope, envelope.session_nonce, state.board_revision,
                    2, negotiation, json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"transitionId\"") == nullptr);

    uint8_t recovery_digest[32] = {};
    memset(recovery_digest, 0xA7, sizeof(recovery_digest));
    OwnerRecoveryRecord recovery_initial = {};
    RL_CHECK_EQ(initializeOwnerRecovery(
                    state.provisioning.board_id.bytes,
                    recovery_digest, recovery_initial),
                OwnerRecoveryStatus::Advanced);
    uint8_t recovery_challenge_bytes[16] = {};
    memset(recovery_challenge_bytes, 0xB8,
           sizeof(recovery_challenge_bytes));
    OwnerRecoveryRecord recovery_window = {};
    RL_CHECK_EQ(openOwnerRecoveryWindow(
                    recovery_initial, recovery_challenge_bytes,
                    91, 17, recovery_window),
                OwnerRecoveryStatus::Advanced);
    ControllerCredentialAuthority current_controller = {};
    memset(current_controller.credential_id, 0xC9,
           sizeof(current_controller.credential_id));
    current_controller.key_id = 21;
    current_controller.generation = 8;
    memset(current_controller.proof_key, 0xDA,
           sizeof(current_controller.proof_key));
    const FixedBytes<16> challenge_request_nonce =
        fixedValue<FixedBytes<16>>(71);
    envelope = outboundEnvelope(
        LanMessageType::OwnerRecoveryChallengeResult, 72);
    envelope.protocol_minor = 1;
    envelope.has_correlation_id = true;
    envelope.correlation_id = fixedValue<RequestId>(73);
    envelope.pairing_credential_id = state.provisioning.board_id;
    envelope.key_id = 0;
    envelope.epoch = 0;
    envelope.sequence = 0;
    envelope.session_nonce = challenge_request_nonce;
    RL_CHECK_EQ(serializeOwnerRecoveryChallengeResult(
                    envelope, challenge_request_nonce, recovery_window,
                    current_controller, json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.type,
                LanMessageType::OwnerRecoveryChallengeResult);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"minimumCandidateKeyId\":\"22\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"candidateGeneration\":\"9\"") != nullptr);

    OwnerRecoveryRecord recovery_authorized = recovery_window;
    recovery_authorized.record_generation += 1U;
    recovery_authorized.phase = OwnerRecoveryPhase::Authorized;
    recovery_authorized.next_board_epoch = 92;
    recovery_authorized.next_controller_epoch = 18;
    recovery_authorized.candidate = current_controller;
    recovery_authorized.candidate.key_id = 22;
    recovery_authorized.candidate.generation = 9;
    recovery_authorized.candidate.credential_id[0] ^= 1U;
    memset(recovery_authorized.request_id, 0xEB,
           sizeof(recovery_authorized.request_id));
    memset(recovery_authorized.request_digest, 0xFC,
           sizeof(recovery_authorized.request_digest));
    RL_CHECK(ownerRecoveryRecordValid(recovery_authorized));
    envelope = outboundEnvelope(
        LanMessageType::OwnerRecoveryAuthorizeResult, 74);
    envelope.protocol_minor = 1;
    envelope.has_correlation_id = true;
    envelope.correlation_id = fixedValue<RequestId>(75);
    memcpy(envelope.pairing_credential_id.bytes,
           recovery_authorized.candidate.credential_id,
           sizeof(envelope.pairing_credential_id.bytes));
    envelope.key_id = recovery_authorized.candidate.key_id;
    envelope.epoch = recovery_authorized.next_board_epoch;
    envelope.sequence = 0;
    memcpy(envelope.session_nonce.bytes,
           recovery_authorized.challenge_nonce,
           sizeof(envelope.session_nonce.bytes));
    RL_CHECK_EQ(serializeOwnerRecoveryAuthorizeResult(
                    envelope, recovery_authorized,
                    json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.type,
                LanMessageType::OwnerRecoveryAuthorizeResult);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"recoveryState\":\"AUTHORIZED_REBOOT_REQUIRED\"") !=
             nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"rebootRequired\":true") != nullptr);

    uint8_t undersized[64] = {};
    envelope = outboundEnvelope(LanMessageType::Snapshot, 41);
    length = 99;
    RL_CHECK_EQ(serializeSnapshot(envelope, state, undersized,
                                 sizeof(undersized), length),
                LanStatus::ResourceLimit);
    RL_CHECK_EQ(length, 0U);

    LanRangingEventPayload event = {};
    event.record_id = record_id;
    event.registration_id = state.registrations[0].registration_id;
    event.device_id = state.registrations[0].device_id;
    event.credential_generation = 4;
    event.status_generation = 10;
    event.board_revision = 12;
    event.policy_revision = 3;
    event.sample_sequence = 44;
    event.distance_mm = 1520;
    event.quality = 91;
    event.measured_at_ms = 1700000000100ULL;

    envelope = outboundEnvelope(LanMessageType::RangingSample, 43);
    envelope.sequence = 13;
    RL_CHECK_EQ(serializeRangingEvent(envelope, event, json, sizeof(json), length),
                LanStatus::Ok);
    uint8_t cached_json[8192] = {};
    size_t cached_length = 0;
    LanSessionIdentityStrings session_identity = {};
    size_t encoded_length = 0;
    RL_CHECK_EQ(encodeBase64UrlExact(
                    envelope.board_id.bytes, sizeof(envelope.board_id.bytes),
                    session_identity.board_id,
                    sizeof(session_identity.board_id), encoded_length),
                LanStatus::Ok);
    RL_CHECK_EQ(encoded_length, 22U);
    RL_CHECK_EQ(encodeBase64UrlExact(
                    envelope.pairing_credential_id.bytes,
                    sizeof(envelope.pairing_credential_id.bytes),
                    session_identity.pairing_credential_id,
                    sizeof(session_identity.pairing_credential_id),
                    encoded_length),
                LanStatus::Ok);
    RL_CHECK_EQ(encoded_length, 22U);
    RL_CHECK_EQ(encodeBase64UrlExact(
                    envelope.session_nonce.bytes,
                    sizeof(envelope.session_nonce.bytes),
                    session_identity.session_nonce,
                    sizeof(session_identity.session_nonce), encoded_length),
                LanStatus::Ok);
    RL_CHECK_EQ(encoded_length, 22U);
    session_identity.valid = true;
    LanRecordIdentityStrings record_identity = {};
    RL_CHECK_EQ(formatLowercaseUuid(record_id, record_identity.record_id),
                LanStatus::Ok);
    RL_CHECK_EQ(encodeBase64UrlExact(
                    event.registration_id.bytes,
                    sizeof(event.registration_id.bytes),
                    record_identity.registration_id,
                    sizeof(record_identity.registration_id),
                    encoded_length),
                LanStatus::Ok);
    RL_CHECK_EQ(encoded_length, 22U);
    RL_CHECK_EQ(encodeBase64UrlExact(
                    event.device_id.bytes, sizeof(event.device_id.bytes),
                    record_identity.device_id,
                    sizeof(record_identity.device_id), encoded_length),
                LanStatus::Ok);
    RL_CHECK_EQ(encoded_length, 22U);
    record_identity.valid = true;
    RL_CHECK_EQ(serializeRangingEvent(
                    envelope, event, session_identity, record_identity,
                    cached_json, sizeof(cached_json), cached_length),
                LanStatus::Ok);
    RL_CHECK_EQ(cached_length, length);
    RL_CHECK(memcmp(cached_json, json, length) == 0);
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.type, LanMessageType::RangingSample);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"securityMode\":\"productionProvisionedSts\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"authenticated\":true") != nullptr);

    // Full-size batches retain each phone's identity/time and fit the existing
    // 8 KiB TX arena even at the largest native integer widths.
    ProductionUwbEvent measurements[8] = {};
    PersistentRegistration registrations[8] = {};
    LanRecordIdentityStrings identities[8] = {};
    LanRangingBatchItem items[8] = {};
    for (uint8_t i = 0; i < 8; ++i) {
        registrations[i] = state.registrations[0];
        registrations[i].registration_id = fixedValue<FixedBytes<16>>(70 + i);
        registrations[i].device_id = fixedValue<DeviceId>(90 + i);
        registrations[i].status_generation = UINT64_MAX;
        registrations[i].credential_generation = UINT32_MAX;
        registrations[i].policy_revision = UINT32_MAX;
        measurements[i].type = ProductionUwbEventType::RangingSample;
        measurements[i].record_index = i;
        measurements[i].valid = true;
        measurements[i].device_id = registrations[i].device_id;
        measurements[i].registration_id = registrations[i].registration_id;
        measurements[i].status_generation = registrations[i].status_generation;
        measurements[i].policy_revision = registrations[i].policy_revision;
        measurements[i].observed_epoch_ms = UINT64_MAX - i;
        measurements[i].distance_mm = 99000;
        measurements[i].quality = 100;
        RequestId id = {};
        RL_CHECK_EQ(makeLanRecordId(envelope.board_id, registrations[i].registration_id, id), LanStatus::Ok);
        RL_CHECK_EQ(formatLowercaseUuid(id, identities[i].record_id), LanStatus::Ok);
        RL_CHECK_EQ(encodeBase64UrlExact(registrations[i].registration_id.bytes, 16,
            identities[i].registration_id, sizeof(identities[i].registration_id), encoded_length), LanStatus::Ok);
        RL_CHECK_EQ(encodeBase64UrlExact(registrations[i].device_id.bytes, 16,
            identities[i].device_id, sizeof(identities[i].device_id), encoded_length), LanStatus::Ok);
        identities[i].valid = true;
        items[i] = {&measurements[i], &registrations[i], &identities[i], UINT64_MAX};
    }
    envelope.type = LanMessageType::RangingBatch;
    for (const size_t count : {1U, 2U, 8U}) {
        RL_CHECK_EQ(serializeRangingBatch(envelope, session_identity, items, count,
            json, sizeof(json), length), LanStatus::Ok);
        if (count < 8) {
            RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
            RL_CHECK_EQ(parsed.type, LanMessageType::RangingBatch);
        } else {
            // Firmware RX is intentionally limited to 4 KiB commands. The
            // Edge-bound TX uses the existing 8 KiB arena independently.
            RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::ResourceLimit);
        }
        RL_CHECK(length < sizeof(json) - 4U);
        for (size_t i = 0; i < count; ++i) {
            RL_CHECK(strstr(reinterpret_cast<const char *>(json), identities[i].record_id) != nullptr);
            char timestamp[64] = {};
            snprintf(timestamp, sizeof(timestamp), "\"measuredAtMs\":\"%llu\"",
                static_cast<unsigned long long>(measurements[i].observed_epoch_ms));
            RL_CHECK(strstr(reinterpret_cast<const char *>(json), timestamp) != nullptr);
        }
    }
    RL_CHECK(serializeRangingBatch(envelope, session_identity, items, 8,
        json, 128, length) != LanStatus::Ok);
    RL_CHECK_EQ(serializeRangingBatch(envelope, session_identity, items, 0,
        json, sizeof(json), length), LanStatus::InvalidArgument);
    RL_CHECK_EQ(serializeRangingBatch(envelope, session_identity, items, 9,
        json, sizeof(json), length), LanStatus::InvalidArgument);
    measurements[1].record_index = 0;
    RL_CHECK_EQ(serializeRangingBatch(envelope, session_identity, items, 2,
        json, sizeof(json), length), LanStatus::DuplicateField);
    measurements[1].record_index = 1;
    registrations[1].state = PersistentRegistrationState::Revoked;
    RL_CHECK_EQ(serializeRangingBatch(envelope, session_identity, items, 2,
        json, sizeof(json), length), LanStatus::InvalidArgument);
    registrations[1].state = PersistentRegistrationState::Approved;
    --measurements[1].status_generation;
    RL_CHECK_EQ(serializeRangingBatch(envelope, session_identity, items, 2,
        json, sizeof(json), length), LanStatus::InvalidArgument);
    envelope.type = LanMessageType::RangingSample;

    for (const int32_t distance : {-1000, -234, -1, 0, 99000}) {
        event.distance_mm = distance;
        RL_CHECK_EQ(serializeRangingEvent(envelope, event, json, sizeof(json), length),
                    LanStatus::Ok);
        char expected[48] = {};
        snprintf(expected, sizeof(expected), "\"distanceMm\":%d", distance);
        RL_CHECK(strstr(reinterpret_cast<const char *>(json), expected) != nullptr);
    }
    for (const int32_t distance : {INT32_MIN, -1001, 99001, INT32_MAX}) {
        event.distance_mm = distance;
        RL_CHECK_EQ(serializeRangingEvent(envelope, event, json, sizeof(json), length),
                    LanStatus::InvalidArgument);
        RL_CHECK_EQ(length, 0U);
    }
    event.distance_mm = -234;

    event.event_id = fixedValue<RequestId>(47);
    event.present = true;
    envelope = outboundEnvelope(LanMessageType::PresenceChanged, 49);
    envelope.sequence = 14;
    RL_CHECK_EQ(serializeRangingEvent(envelope, event, json, sizeof(json), length),
                LanStatus::Ok);
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.type, LanMessageType::PresenceChanged);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"state\":\"present\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"distanceMm\":-234") != nullptr);

    const RequestId campaign = fixedValue<RequestId>(71);
    const RequestId attempt = fixedValue<RequestId>(73);
    envelope = outboundEnvelope(LanMessageType::MigrationReady, 75);
    envelope.sequence = 15;
    envelope.has_correlation_id = true;
    envelope.correlation_id = attempt;
    RL_CHECK_EQ(serializeMigrationReady(
                    envelope, campaign, attempt,
                    kRole1MigrationMaximumChunkBytes,
                    true,
                    json, sizeof(json), length), LanStatus::Ok);
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.type, LanMessageType::MigrationReady);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"requiredOffset\":\"0\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"maximumChunkBytes\":2048") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"transferRequired\":true") != nullptr);

    Role1MigrationTerminalResult terminal = {};
    terminal.status = Role1MigrationRuntimeStatus::Completed;
    terminal.operation_id = attempt;
    terminal.expected_image_bytes = 4096;
    terminal.received_image_bytes = 4096;
    terminal.completion_provenance =
        Role1MigrationCompletionProvenance::Streamed;
    envelope = outboundEnvelope(LanMessageType::MigrationResult, 77);
    envelope.sequence = 16;
    envelope.has_correlation_id = true;
    envelope.correlation_id = attempt;
    RL_CHECK_EQ(serializeMigrationResult(
                    envelope, campaign, terminal,
                    json, sizeof(json), length), LanStatus::Ok);
    RL_CHECK_EQ(parseLanEnvelope(json, length, parsed), LanStatus::Ok);
    RL_CHECK_EQ(parsed.type, LanMessageType::MigrationResult);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"status\":\"completed\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"recoveredFromFullReadback\":false") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"completionProvenance\":\"streamed\"") != nullptr);

    terminal.received_image_bytes = 1;
    RL_CHECK_EQ(serializeMigrationResult(
                    envelope, campaign, terminal,
                    json, sizeof(json), length),
                LanStatus::InvalidArgument);

    terminal.received_image_bytes = 0;
    terminal.completion_provenance =
        Role1MigrationCompletionProvenance::FullReadbackRecovery;
    terminal.recovered_from_full_readback = true;
    RL_CHECK_EQ(serializeMigrationResult(
                    envelope, campaign, terminal,
                    json, sizeof(json), length), LanStatus::Ok);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"completionProvenance\":"
                    "\"fullReadbackRecovery\"") != nullptr);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"recoveredFromFullReadback\":true") != nullptr);

    terminal.completion_provenance =
        Role1MigrationCompletionProvenance::PreviouslyCompleted;
    terminal.recovered_from_full_readback = false;
    RL_CHECK_EQ(serializeMigrationResult(
                    envelope, campaign, terminal,
                    json, sizeof(json), length), LanStatus::Ok);
    RL_CHECK(strstr(reinterpret_cast<const char *>(json),
                    "\"completionProvenance\":"
                    "\"previouslyCompleted\"") != nullptr);
    terminal.recovered_from_full_readback = true;
    RL_CHECK_EQ(serializeMigrationResult(
                    envelope, campaign, terminal,
                    json, sizeof(json), length),
                LanStatus::InvalidArgument);
    return true;
}
