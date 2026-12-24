#include "rangelink_production/ble_application.h"
#include "rangelink_production/ble_channel_renewal.h"

#include <string.h>

#include "protocol_contract.hpp"
#include "rangelink_core/alias.h"
#include "rangelink_core/fixed_types.h"
#include "rangelink_production/ble_capabilities.h"
#include "rangelink_production/byte_order.h"
#include "rangelink_production/cbor.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/presence_policy.h"
#include "rangelink_production/lan_receipt_journal.h"
#include "rangelink_production/secure_channel.h"
#include "rangelink_production/wire.h"

namespace rangelink {
namespace production {
namespace {

using protocol::ErrorCode;
using protocol::MessageType;
using protocol::RecordFlag;

constexpr uint16_t kRequestResultRegistered = 1;

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return true;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate == 0;
}

bool clockWithinSkew(uint64_t claimed, uint64_t now) {
    if (claimed == 0 || now == 0) return false;
    const uint64_t difference = claimed > now ? claimed - now : now - claimed;
    return difference <= kRegistrationMaximumClockSkewMs;
}

bool readKey(CborReader &reader, uint64_t expected) {
    uint64_t key = 0;
    return reader.readUnsigned(key) == CborStatus::Ok && key == expected;
}

bool readFixed(CborReader &reader, uint8_t *output, size_t expected_length) {
    const uint8_t *value = nullptr;
    size_t length = 0;
    if (reader.readBytes(value, length) != CborStatus::Ok ||
        length != expected_length) return false;
    memcpy(output, value, length);
    return true;
}

bool readUnsigned(CborReader &reader, uint64_t maximum, uint64_t &output) {
    return reader.readUnsigned(output) == CborStatus::Ok && output <= maximum;
}

bool readConstantText(CborReader &reader, const char *expected) {
    const uint8_t *value = nullptr;
    size_t length = 0;
    const size_t expected_length = strlen(expected);
    return reader.readText(value, length) == CborStatus::Ok &&
        length == expected_length && memcmp(value, expected, length) == 0;
}

bool validErrorCode(uint64_t code) {
    return (code >= static_cast<uint16_t>(ErrorCode::Malformed) &&
            code <= static_cast<uint16_t>(ErrorCode::RevocationRequired)) ||
        code == static_cast<uint16_t>(ErrorCode::Internal);
}

struct RegisterRequestData {
    core::DeviceId device_id;
    core::PublicKeyFingerprint identity_fingerprint;
    core::Alias alias;
    const uint8_t *capabilities;
    size_t capabilities_length;
    uint8_t capability_digest[32];
    uint8_t registration_nonce[32];
    uint8_t signature[64];
    uint64_t requested_at_ms;
    core::RequestId operation_id;
};

bool parseRegisterRequest(
    const uint8_t *body,
    size_t body_length,
    RegisterRequestData &output
) {
    memset(&output, 0, sizeof(output));
    CborReader reader(body, body_length);
    size_t field_count = 0;
    if (reader.readMapHeader(field_count) != CborStatus::Ok || field_count != 10 ||
        !readKey(reader, 0) || !readFixed(reader, output.device_id.bytes, 16) ||
        !readKey(reader, 1) || !readFixed(reader, output.identity_fingerprint.bytes, 32) ||
        !readKey(reader, 2)) return false;
    const uint8_t *alias = nullptr;
    size_t alias_length = 0;
    if (reader.readText(alias, alias_length) != CborStatus::Ok ||
        core::assignAlias(output.alias, alias, alias_length, true) !=
            core::AliasStatus::Valid ||
        !readKey(reader, 3)) return false;
    size_t version_count = 0;
    uint64_t major = 0;
    uint64_t minor = 0;
    if (reader.readArrayHeader(version_count) != CborStatus::Ok ||
        version_count != 2 ||
        !readUnsigned(reader, UINT8_MAX, major) ||
        !readUnsigned(reader, UINT8_MAX, minor) ||
        major != protocol::kV2Major || minor != protocol::kV2Minor ||
        !readKey(reader, 4)) return false;
    const size_t capability_start = reader.position();
    if (reader.skip() != CborStatus::Ok) return false;
    output.capabilities = body + capability_start;
    output.capabilities_length = reader.position() - capability_start;
    return validateProductionClientCapabilities(
               output.capabilities, output.capabilities_length) &&
        readKey(reader, 5) && readFixed(reader, output.capability_digest, 32) &&
        readKey(reader, 6) && readFixed(reader, output.registration_nonce, 32) &&
        readKey(reader, 7) && readFixed(reader, output.signature, 64) &&
        readKey(reader, 8) && readUnsigned(reader, UINT64_MAX, output.requested_at_ms) &&
        readKey(reader, 9) && readFixed(reader, output.operation_id.bytes, 16) &&
        reader.finished() && !core::fixedBytesAreZero(output.device_id) &&
        !core::fixedBytesAreZero(output.identity_fingerprint) &&
        !bytesAreZero(output.registration_nonce, sizeof(output.registration_nonce)) &&
        !core::fixedBytesAreZero(output.operation_id);
}

bool buildRegisterLogicalBody(
    const RegisterRequestData &request,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    CborWriter writer(output, capacity);
    writer.writeMapHeader(9);
    writer.writeUnsigned(0); writer.writeBytes(request.device_id.bytes, 16);
    writer.writeUnsigned(1); writer.writeBytes(request.identity_fingerprint.bytes, 32);
    writer.writeUnsigned(2);
    writer.writeText(reinterpret_cast<const char *>(request.alias.bytes),
                     request.alias.byte_length);
    writer.writeUnsigned(3); writer.writeArrayHeader(2);
    writer.writeUnsigned(protocol::kV2Major); writer.writeUnsigned(protocol::kV2Minor);
    writer.writeUnsigned(4);
    writer.writeCanonicalValue(request.capabilities, request.capabilities_length);
    writer.writeUnsigned(5); writer.writeBytes(request.capability_digest, 32);
    writer.writeUnsigned(6); writer.writeBytes(request.registration_nonce, 32);
    writer.writeUnsigned(8); writer.writeUnsigned(request.requested_at_ms);
    writer.writeUnsigned(9); writer.writeBytes(request.operation_id.bytes, 16);
    output_length = writer.size();
    return writer.ok();
}

struct StatusQueryData {
    core::DeviceId device_id;
    uint64_t known_generation;
    core::RequestId operation_id;
};

bool parseStatusQuery(const uint8_t *body, size_t length, StatusQueryData &output) {
    memset(&output, 0, sizeof(output));
    CborReader reader(body, length);
    size_t fields = 0;
    return reader.readMapHeader(fields) == CborStatus::Ok && fields == 3 &&
        readKey(reader, 0) && readFixed(reader, output.device_id.bytes, 16) &&
        readKey(reader, 1) && readUnsigned(reader, UINT64_MAX, output.known_generation) &&
        readKey(reader, 2) && readFixed(reader, output.operation_id.bytes, 16) &&
        reader.finished() && !core::fixedBytesAreZero(output.device_id) &&
        !core::fixedBytesAreZero(output.operation_id);
}

struct SessionRequestData {
    core::DeviceId device_id;
    core::FixedBytes<16> registration_id;
    uint32_t credential_generation;
    uint8_t client_nonce[32];
    uint8_t phone_address[8];
    uint8_t address_length;
    uint8_t channel;
    uint8_t preamble_index;
    uint8_t capability_digest[32];
};

bool parseSessionRequest(const uint8_t *body, size_t length, SessionRequestData &output) {
    memset(&output, 0, sizeof(output));
    CborReader reader(body, length);
    size_t fields = 0;
    uint64_t value = 0;
    if (reader.readMapHeader(fields) != CborStatus::Ok || fields != 10 ||
        !readKey(reader, 0) || !readFixed(reader, output.device_id.bytes, 16) ||
        !readKey(reader, 1) || !readFixed(reader, output.registration_id.bytes, 16) ||
        !readKey(reader, 2) || !readUnsigned(reader, UINT32_MAX, value)) return false;
    output.credential_generation = static_cast<uint32_t>(value);
    if (!readKey(reader, 3) || !readFixed(reader, output.client_nonce, 32) ||
        !readKey(reader, 4)) return false;
    const uint8_t *address = nullptr;
    size_t address_length = 0;
    if (reader.readBytes(address, address_length) != CborStatus::Ok ||
        (address_length != 2 && address_length != 8)) return false;
    output.address_length = static_cast<uint8_t>(address_length);
    memcpy(output.phone_address, address, address_length);
    if (!readKey(reader, 5) || !readUnsigned(reader, UINT8_MAX, value)) return false;
    output.channel = static_cast<uint8_t>(value);
    if (!readKey(reader, 6) || !readUnsigned(reader, UINT8_MAX, value)) return false;
    output.preamble_index = static_cast<uint8_t>(value);
    if (!readKey(reader, 7)) return false;
    size_t config_count = 0;
    bool has_production_config = false;
    uint8_t seen_configs[32] = {};
    if (reader.readArrayHeader(config_count) != CborStatus::Ok ||
        config_count == 0 || config_count > 8) return false;
    for (size_t index = 0; index < config_count; ++index) {
        if (!readUnsigned(reader, UINT8_MAX, value)) return false;
        const uint8_t config = static_cast<uint8_t>(value);
        const uint8_t mask = static_cast<uint8_t>(1U << (config & 7U));
        if ((seen_configs[config >> 3U] & mask) != 0) return false;
        seen_configs[config >> 3U] = static_cast<uint8_t>(seen_configs[config >> 3U] | mask);
        has_production_config = has_production_config ||
            config == protocol::kProductionAndroidxConfigId;
    }
    return has_production_config &&
        readKey(reader, 8) && readFixed(reader, output.capability_digest, 32) &&
        readKey(reader, 9) && readConstantText(reader, protocol::kProductionFiraProfile) &&
        reader.finished() && !core::fixedBytesAreZero(output.device_id) &&
        !core::fixedBytesAreZero(output.registration_id) &&
        output.credential_generation != 0 &&
        !bytesAreZero(output.client_nonce, sizeof(output.client_nonce)) &&
        !bytesAreZero(output.phone_address, output.address_length) &&
        (output.channel == 5 || output.channel == 9) &&
        (output.preamble_index >= 9 && output.preamble_index <= 12);
}

struct SessionAcceptData {
    core::FixedBytes<16> session_handle;
    uint8_t offer_hash[32];
    uint32_t credential_generation;
    uint64_t accepted_at_ms;
    uint8_t acceptance_hash[32];
};

bool parseSessionAccept(const uint8_t *body, size_t length, SessionAcceptData &output) {
    memset(&output, 0, sizeof(output));
    CborReader reader(body, length);
    size_t fields = 0;
    uint64_t generation = 0;
    return reader.readMapHeader(fields) == CborStatus::Ok && fields == 6 &&
        readKey(reader, 0) && readFixed(reader, output.session_handle.bytes, 16) &&
        readKey(reader, 1) && readFixed(reader, output.offer_hash, 32) &&
        readKey(reader, 2) && readUnsigned(reader, UINT32_MAX, generation) &&
        (output.credential_generation = static_cast<uint32_t>(generation), true) &&
        readKey(reader, 3) && readConstantText(reader, protocol::kProductionFiraProfile) &&
        readKey(reader, 4) && readUnsigned(reader, UINT64_MAX, output.accepted_at_ms) &&
        readKey(reader, 5) && readFixed(reader, output.acceptance_hash, 32) &&
        reader.finished() && !core::fixedBytesAreZero(output.session_handle) &&
        !bytesAreZero(output.offer_hash, 32) && output.credential_generation != 0 &&
        output.accepted_at_ms != 0 && !bytesAreZero(output.acceptance_hash, 32);
}

bool buildSessionAcceptTbs(
    const SessionAcceptData &accept,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    CborWriter writer(output, capacity);
    writer.writeMapHeader(5);
    writer.writeUnsigned(0); writer.writeBytes(accept.session_handle.bytes, 16);
    writer.writeUnsigned(1); writer.writeBytes(accept.offer_hash, 32);
    writer.writeUnsigned(2); writer.writeUnsigned(accept.credential_generation);
    writer.writeUnsigned(3);
    writer.writeText(protocol::kProductionFiraProfile,
                     strlen(protocol::kProductionFiraProfile));
    writer.writeUnsigned(4); writer.writeUnsigned(accept.accepted_at_ms);
    length = writer.size();
    return writer.ok();
}

struct SessionStopData {
    core::FixedBytes<16> session_handle;
    uint64_t stop_generation;
    uint16_t reason_code;
    uint64_t stopped_at_ms;
};

bool parseSessionStop(const uint8_t *body, size_t length, SessionStopData &output) {
    memset(&output, 0, sizeof(output));
    CborReader reader(body, length);
    size_t fields = 0;
    uint64_t reason = 0;
    return reader.readMapHeader(fields) == CborStatus::Ok && fields == 4 &&
        readKey(reader, 0) && readFixed(reader, output.session_handle.bytes, 16) &&
        readKey(reader, 1) && readUnsigned(reader, UINT64_MAX, output.stop_generation) &&
        readKey(reader, 2) && readUnsigned(reader, UINT8_MAX, reason) &&
        (output.reason_code = static_cast<uint16_t>(reason), true) && validErrorCode(reason) &&
        readKey(reader, 3) && readUnsigned(reader, UINT64_MAX, output.stopped_at_ms) &&
        reader.finished() && !core::fixedBytesAreZero(output.session_handle) &&
        output.stop_generation != 0 && output.stopped_at_ms != 0;
}

int findRecordByDevice(const PersistentState &state, const core::DeviceId &device_id) {
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        if (state.registrations[index].occupied &&
            core::fixedBytesEqual(state.registrations[index].device_id, device_id)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

int findRecordByRegistrationId(
    const PersistentState &state,
    const core::FixedBytes<16> &registration_id
) {
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        if (state.registrations[index].occupied &&
            core::fixedBytesEqual(state.registrations[index].registration_id,
                                  registration_id)) return static_cast<int>(index);
    }
    return -1;
}

int findRequestResult(const PersistentState &state, const core::RequestId &request_id) {
    for (size_t index = 0; index < kPersistentRequestCacheCapacity; ++index) {
        if (state.request_results[index].occupied &&
            core::fixedBytesEqual(state.request_results[index].request_id,
                                  request_id)) return static_cast<int>(index);
    }
    return -1;
}

bool operationOwnsRecord(
    const PersistentRegistration &record,
    const core::RequestId &operation_id
) {
    return record.occupied && !record.tombstone &&
        core::fixedBytesEqual(record.active_request_id, operation_id);
}

int findRequestInsertSlot(const PersistentState &state) {
    for (size_t index = 0; index < kPersistentRequestCacheCapacity; ++index) {
        if (!state.request_results[index].occupied) return static_cast<int>(index);
    }
    int candidate = -1;
    uint64_t oldest_generation = UINT64_MAX;
    for (size_t index = 0; index < kPersistentRequestCacheCapacity; ++index) {
        const PersistentRequestResult &entry = state.request_results[index];
        const PersistentRegistration &record = state.registrations[entry.record_index];
        if (operationOwnsRecord(record, entry.request_id)) continue;
        if (entry.result_generation < oldest_generation) {
            oldest_generation = entry.result_generation;
            candidate = static_cast<int>(index);
        }
    }
    return candidate;
}

void copyStatusSnapshot(
    PersistentRequestResult &entry,
    const PersistentRegistration &record,
    uint8_t record_index
) {
    entry.record_index = record_index;
    entry.device_id = record.device_id;
    entry.registration_id = record.registration_id;
    entry.state = record.state;
    entry.status_generation = record.status_generation;
    entry.credential_generation = record.credential_generation;
    entry.updated_at_ms = record.updated_at_ms;
    entry.expires_at_ms = record.pending_expires_at_ms;
}

void refreshRequestSnapshots(
    PersistentState &state,
    uint8_t record_index,
    const PersistentRegistration &record
) {
    for (size_t index = 0; index < kPersistentRequestCacheCapacity; ++index) {
        PersistentRequestResult &entry = state.request_results[index];
        if (entry.occupied && entry.record_index == record_index &&
            core::fixedBytesEqual(entry.device_id, record.device_id) &&
            core::fixedBytesEqual(entry.registration_id, record.registration_id)) {
            copyStatusSnapshot(entry, record, record_index);
            entry.result_generation = state.board_revision;
        }
    }
}

bool randomNonZero(uint8_t *output, size_t length) {
    for (uint8_t attempt = 0; attempt < 4; ++attempt) {
        if (CryptoProvider::randomBytes(output, length) != CryptoStatus::Ok) return false;
        if (!bytesAreZero(output, length)) return true;
    }
    return false;
}

bool registrationIdUnique(
    const PersistentState &state,
    const core::FixedBytes<16> &candidate
) {
    return findRecordByRegistrationId(state, candidate) < 0;
}

bool makeRegistrationId(
    const PersistentState &state,
    core::FixedBytes<16> &output
) {
    for (uint8_t attempt = 0; attempt < 4; ++attempt) {
        if (!randomNonZero(output.bytes, sizeof(output.bytes))) return false;
        if (registrationIdUnique(state, output)) return true;
    }
    core::clearFixedBytes(output);
    return false;
}

bool writeStatusBody(
    CborWriter &writer,
    const core::DeviceId &device_id,
    const core::FixedBytes<16> &registration_id,
    PersistentRegistrationState state,
    uint64_t status_generation,
    uint32_t credential_generation,
    uint64_t updated_at_ms,
    uint64_t expires_at_ms,
    const core::RequestId &operation_id
) {
    writer.writeMapHeader(10);
    writer.writeUnsigned(0); writer.writeBytes(device_id.bytes, 16);
    writer.writeUnsigned(1); writer.writeBytes(registration_id.bytes, 16);
    writer.writeUnsigned(2); writer.writeUnsigned(static_cast<uint8_t>(state));
    writer.writeUnsigned(3); writer.writeUnsigned(status_generation);
    writer.writeUnsigned(4); writer.writeUnsigned(credential_generation);
    writer.writeUnsigned(5);
    if (state == PersistentRegistrationState::Rejected) {
        writer.writeUnsigned(static_cast<uint16_t>(ErrorCode::Forbidden));
    } else if (state == PersistentRegistrationState::Expired) {
        writer.writeUnsigned(static_cast<uint16_t>(ErrorCode::Expired));
    } else if (state == PersistentRegistrationState::Revoked) {
        writer.writeUnsigned(static_cast<uint16_t>(ErrorCode::RevocationRequired));
    } else {
        writer.writeNull();
    }
    writer.writeUnsigned(6); writer.writeUnsigned(updated_at_ms);
    writer.writeUnsigned(7);
    if (state == PersistentRegistrationState::Pending) writer.writeUnsigned(expires_at_ms);
    else writer.writeNull();
    writer.writeUnsigned(8);
    if (state == PersistentRegistrationState::Pending) {
        writer.writeUnsigned(kRegistrationStatusRetryAfterMs);
    } else {
        writer.writeNull();
    }
    writer.writeUnsigned(9); writer.writeBytes(operation_id.bytes, 16);
    return writer.ok();
}

bool writeSessionOffer(
    CborWriter &writer,
    const ProductionBleSession &session,
    const uint8_t session_key[16],
    bool include_hash
) {
    writer.writeMapHeader(include_hash ? 19 : 18);
    writer.writeUnsigned(0); writer.writeBytes(session.device_id.bytes, 16);
    writer.writeUnsigned(1); writer.writeBytes(session.registration_id.bytes, 16);
    writer.writeUnsigned(2); writer.writeUnsigned(session.credential_generation);
    writer.writeUnsigned(3); writer.writeBytes(session.session_handle.bytes, 16);
    writer.writeUnsigned(4); writer.writeBytes(session.session_nonce, 32);
    writer.writeUnsigned(5); writer.writeUnsigned(session.session_id);
    writer.writeUnsigned(6); writer.writeUnsigned(0);
    writer.writeUnsigned(7);
    writer.writeBytes(session.phone_address, session.address_length);
    writer.writeUnsigned(8);
    writer.writeBytes(session.board_address, session.address_length);
    writer.writeUnsigned(9); writer.writeUnsigned(session.channel);
    writer.writeUnsigned(10); writer.writeUnsigned(session.preamble_index);
    writer.writeUnsigned(11); writer.writeUnsigned(2400);
    writer.writeUnsigned(12);
    writer.writeText(protocol::kProductionFiraProfile,
                     strlen(protocol::kProductionFiraProfile));
    writer.writeUnsigned(13);
    writer.writeText(protocol::kProductionFiraConfigName,
                     strlen(protocol::kProductionFiraConfigName));
    writer.writeUnsigned(14); writer.writeUnsigned(protocol::kProductionAndroidxConfigId);
    writer.writeUnsigned(15); writer.writeText("provisioned", 11);
    writer.writeUnsigned(16); writer.writeBytes(session_key, 16);
    writer.writeUnsigned(17); writer.writeUnsigned(session.expires_at_ms);
    if (include_hash) {
        writer.writeUnsigned(18); writer.writeBytes(session.offer_hash, 32);
    }
    return writer.ok();
}

bool buildTbsRecord(
    const RecordHeader &source,
    uint16_t message_type,
    uint16_t flags,
    uint64_t sequence,
    const uint8_t *body,
    size_t body_length,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    output_length = 0;
    if (body_length > protocol::kMaxBodyBytes ||
        capacity < protocol::kRecordHeaderBytes + body_length) return false;
    RecordHeader header = source;
    header.message_type = message_type;
    header.flags = flags;
    header.sequence = sequence;
    header.body_length = static_cast<uint32_t>(body_length);
    if (encodeRecordHeader(header, output) != WireStatus::Ok) return false;
    memcpy(output + protocol::kRecordHeaderBytes, body, body_length);
    output_length = protocol::kRecordHeaderBytes + body_length;
    return true;
}

ErrorCode errorForStatus(BleApplicationStatus status) {
    switch (status) {
        case BleApplicationStatus::Unauthorized: return ErrorCode::Unauthorized;
        case BleApplicationStatus::Forbidden: return ErrorCode::Forbidden;
        case BleApplicationStatus::NotFound: return ErrorCode::NotFound;
        case BleApplicationStatus::InvalidState: return ErrorCode::InvalidState;
        case BleApplicationStatus::Expired: return ErrorCode::Expired;
        case BleApplicationStatus::IdempotencyConflict:
            return ErrorCode::IdempotencyConflict;
        case BleApplicationStatus::CapabilityMismatch:
            return ErrorCode::CapabilityMismatch;
        case BleApplicationStatus::ResourceLimit: return ErrorCode::ResourceLimit;
        case BleApplicationStatus::CryptoFailure: return ErrorCode::CryptoFailure;
        case BleApplicationStatus::PersistenceFailure: return ErrorCode::Internal;
        default: return ErrorCode::Malformed;
    }
}

const char *safeDetail(BleApplicationStatus status) {
    switch (status) {
        case BleApplicationStatus::Unauthorized: return "identity not authorized";
        case BleApplicationStatus::Forbidden: return "operation forbidden";
        case BleApplicationStatus::NotFound: return "registration not found";
        case BleApplicationStatus::InvalidState: return "invalid registration or session state";
        case BleApplicationStatus::Expired: return "request or session expired";
        case BleApplicationStatus::IdempotencyConflict: return "operation id conflict";
        case BleApplicationStatus::CapabilityMismatch: return "capability mismatch";
        case BleApplicationStatus::ResourceLimit: return "bounded resource unavailable";
        case BleApplicationStatus::CryptoFailure: return "cryptographic validation failed";
        case BleApplicationStatus::PersistenceFailure: return "durable update failed";
        default: return "malformed request";
    }
}

} // namespace

bool productionRangingSessionAuthorized(
    const PersistentRegistration &registration,
    const ProductionBleSession *session,
    size_t expected_record_index,
    uint64_t now_epoch_ms
) {
    return now_epoch_ms != 0 &&
        expected_record_index < kPersistentRegistrationCapacity &&
        session != nullptr && session->occupied && session->accepted &&
        session->record_index == expected_record_index &&
        registration.occupied && !registration.tombstone &&
        !registration.deleted &&
        registration.state == PersistentRegistrationState::Approved &&
        registration.credential_generation != 0 &&
        session->credential_generation == registration.credential_generation &&
        session->start_generation != 0 &&
        core::fixedBytesEqual(session->device_id, registration.device_id) &&
        core::fixedBytesEqual(session->registration_id,
                              registration.registration_id) &&
        !bytesAreZero(session->psts.authentication_key,
                      sizeof(session->psts.authentication_key)) &&
        !bytesAreZero(session->psts.sts_v, sizeof(session->psts.sts_v)) &&
        session->channel_expires_at_ms != 0 &&
        now_epoch_ms <= session->channel_expires_at_ms &&
        (session->start_deadline_ms == 0 ||
         now_epoch_ms <= session->start_deadline_ms);
}

BleApplicationConnectionState::BleApplicationConnectionState() { reset(); }

void BleApplicationConnectionState::reset() {
    registration_grant = 0;
    CryptoProvider::secureZero(registration_binding, sizeof(registration_binding));
    last_request_sequence = 0;
    last_response_sequence = 0;
    core::clearFixedBytes(last_request_id);
    renewal_negotiated = false;
    renewal_confirm_pending = false;
    renewal_confirm_deadline_ms = 0;
    CryptoProvider::secureZero(renewal_nonce, sizeof(renewal_nonce));
}

BoardBleApplication::BoardBleApplication()
    : state_(nullptr), atomic_store_(nullptr), blob_store_(nullptr),
      ranging_terminator_(nullptr), registration_access_(nullptr), channel_renewal_(nullptr),
      next_start_generation_(1) {
    memset(sessions_, 0, sizeof(sessions_));
    memset(plaintext_, 0, sizeof(plaintext_));
    memset(response_body_, 0, sizeof(response_body_));
    memset(scratch_record_, 0, sizeof(scratch_record_));
}

BoardBleApplication::~BoardBleApplication() { reset(); }

bool BoardBleApplication::begin(
    PersistentState &state,
    AtomicPersistentStore &atomic_store,
    StateBlobStore &blob_store,
    RangingAuthorizationTerminator &ranging_terminator
) {
    reset();
    if (!atomic_store.loaded() || state.storage_generation == 0 || state.board_epoch == 0) {
        return false;
    }
    state_ = &state;
    atomic_store_ = &atomic_store;
    blob_store_ = &blob_store;
    ranging_terminator_ = &ranging_terminator;
    return true;
}

void BoardBleApplication::setRangingAuthorizationTerminator(
    RangingAuthorizationTerminator &ranging_terminator
) {
    ranging_terminator_ = &ranging_terminator;
}

void BoardBleApplication::reset() {
    if (channel_renewal_ != nullptr) channel_renewal_->cancel();
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        clearSession(index);
    }
    CryptoProvider::secureZero(plaintext_, sizeof(plaintext_));
    CryptoProvider::secureZero(response_body_, sizeof(response_body_));
    CryptoProvider::secureZero(scratch_record_, sizeof(scratch_record_));
    state_ = nullptr;
    atomic_store_ = nullptr;
    blob_store_ = nullptr;
    ranging_terminator_ = nullptr;
    registration_access_ = nullptr;
    next_start_generation_ = 1;
}

bool BoardBleApplication::prepareForTlsHandshake() {
    return channel_renewal_ == nullptr || channel_renewal_->retireForTlsHandshake();
}

void BoardBleApplication::releaseCompletedRenewalTask() {
    if (channel_renewal_ != nullptr) channel_renewal_->releaseCompletedTask();
}

void BoardBleApplication::clearSession(size_t record_index) {
    if (record_index >= kPersistentRegistrationCapacity) return;
    ProvisionedStsCrypto::clear(sessions_[record_index].psts);
    CryptoProvider::secureZero(&sessions_[record_index], sizeof(sessions_[record_index]));
}

bool BoardBleApplication::commitOrReload() {
    if (state_ == nullptr || atomic_store_ == nullptr || blob_store_ == nullptr) return false;
    if (atomic_store_->commit(*blob_store_, *state_) == StateCodecStatus::Ok) return true;
    if (atomic_store_->load(*blob_store_, *state_) != StateCodecStatus::Ok) {
        clearPersistentState(*state_);
    }
    return false;
}

BleApplicationStatus BoardBleApplication::process(
    BoardBleHandshake &handshake,
    BleApplicationConnectionState &connection,
    const uint8_t *record,
    size_t record_length,
    uint64_t now_epoch_ms,
    uint8_t *response,
    size_t response_capacity,
    size_t &response_length
) {
    response_length = 0;
    if (state_ == nullptr || atomic_store_ == nullptr || blob_store_ == nullptr ||
        record == nullptr || response == nullptr || now_epoch_ms == 0) {
        return BleApplicationStatus::InvalidArgument;
    }
    if (!handshake.established(now_epoch_ms)) return BleApplicationStatus::HandshakeRequired;

    RecordHeader inspected = {};
    size_t expected_length = 0;
    if (parseRecordHeader(record, record_length, inspected, expected_length) != WireStatus::Ok) {
        return BleApplicationStatus::InvalidRecord;
    }
    if (inspected.message_type == static_cast<uint16_t>(MessageType::ChannelRenewalCommit) &&
        channel_renewal_ != nullptr) {
        return channel_renewal_->commit(*this, handshake, connection, record, record_length,
            now_epoch_ms, plaintext_, sizeof(plaintext_), response, response_capacity, response_length);
    }
    if (connection.renewal_confirm_pending &&
        (now_epoch_ms > connection.renewal_confirm_deadline_ms ||
         inspected.message_type != static_cast<uint16_t>(MessageType::ChannelRenewalConfirm))) {
        return BleApplicationStatus::HandshakeRequired;
    }
    OpenedRecord opened = {};
    const SecureRecordStatus opened_status = handshake.secureChannel().open(
        record, record_length, plaintext_, sizeof(plaintext_), opened
    );
    if (opened_status == SecureRecordStatus::ExactDuplicate) {
        const uint8_t *cached = handshake.secureChannel().lastEncodedRecord();
        const size_t cached_length = handshake.secureChannel().lastEncodedRecordLength();
        if (inspected.sequence != connection.last_request_sequence ||
            !core::fixedBytesEqual(inspected.request_id, connection.last_request_id) ||
            connection.last_response_sequence + 1U !=
                handshake.secureChannel().nextTransmitSequence() ||
            cached == nullptr || cached_length > response_capacity) {
            return BleApplicationStatus::InvalidRecord;
        }
        memcpy(response, cached, cached_length);
        response_length = cached_length;
        return BleApplicationStatus::ExactDuplicate;
    }
    if (opened_status != SecureRecordStatus::Ok ||
        (opened.header.flags & (static_cast<uint16_t>(RecordFlag::Response) |
                                static_cast<uint16_t>(RecordFlag::Error))) != 0) {
        return opened_status == SecureRecordStatus::CryptoFailure
            ? BleApplicationStatus::CryptoFailure
            : BleApplicationStatus::InvalidRecord;
    }

    BleApplicationStatus result = BleApplicationStatus::InvalidBody;
    uint16_t response_type = static_cast<uint16_t>(MessageType::Error);
    uint16_t response_flags = static_cast<uint16_t>(RecordFlag::Response) |
        static_cast<uint16_t>(RecordFlag::Error);
    size_t body_length = 0;
    int created_session_index = -1;
    int accepted_session_index = -1;
    uint64_t accepted_start_generation = 0;
    uint64_t accepted_start_deadline = 0;

    if (channel_renewal_ != nullptr && BleChannelRenewal::isRequest(opened.header.message_type)) {
        result = channel_renewal_->request(*this, handshake, connection, opened, now_epoch_ms,
            response_body_, sizeof(response_body_), body_length, response_type);
        if (result == BleApplicationStatus::Ok) {
            response_flags = static_cast<uint16_t>(RecordFlag::Response);
        }
    } else if (opened.header.message_type == static_cast<uint16_t>(MessageType::RegistrationUnlock)) {
        CborReader reader(opened.body, opened.body_length);
        size_t fields = 0;
        uint8_t key[32] = {};
        connection.registration_grant = 0;
        CryptoProvider::secureZero(connection.registration_binding, 32);
        if (reader.readMapHeader(fields) == CborStatus::Ok && fields == 1 &&
            readKey(reader, 0) && readFixed(reader, key, sizeof(key)) && reader.finished()) {
            if (registration_access_ != nullptr && registration_access_->configured() &&
                !registration_access_->windowOpen()) {
                result = BleApplicationStatus::Expired;
            } else if (registration_access_ != nullptr &&
                registration_access_->unlock(key, connection.registration_grant)) {
                memcpy(connection.registration_binding, handshake.secureChannelBinding(), 32);
                CborWriter writer(response_body_, sizeof(response_body_));
                writer.writeMapHeader(3);
                writer.writeUnsigned(0); writer.writeBytes(opened.header.request_id.bytes, 16);
                writer.writeUnsigned(1); writer.writeUnsigned(opened.header.sequence);
                writer.writeUnsigned(2); writer.writeUnsigned(connection.registration_grant);
                body_length = writer.size();
                result = writer.ok() ? BleApplicationStatus::Ok : BleApplicationStatus::ResourceLimit;
                response_type = static_cast<uint16_t>(MessageType::Ack);
                response_flags = static_cast<uint16_t>(RecordFlag::Response);
            } else {
                result = BleApplicationStatus::Forbidden;
            }
        }
        CryptoProvider::secureZero(key, sizeof(key));
    } else if (opened.header.message_type == static_cast<uint16_t>(MessageType::RegisterRequest)) {
        RegisterRequestData request = {};
        if (parseRegisterRequest(opened.body, opened.body_length, request)) {
            uint8_t computed_capability_digest[32] = {};
            const ByteSpan capability_span = {request.capabilities,
                                              request.capabilities_length};
            const CryptoStatus capability_hashed = hashDomainSeparated(
                protocol::kCapabilityDigestDomain, &capability_span, 1,
                computed_capability_digest
            );
            if (!core::fixedBytesEqual(request.device_id, handshake.clientDeviceId()) ||
                !core::fixedBytesEqual(request.identity_fingerprint,
                                       handshake.clientIdentityFingerprint())) {
                result = BleApplicationStatus::Unauthorized;
            } else if (capability_hashed != CryptoStatus::Ok ||
                       !CryptoProvider::constantTimeEqual(
                           computed_capability_digest, request.capability_digest, 32) ||
                       !CryptoProvider::constantTimeEqual(
                           request.capability_digest,
                           handshake.clientCapabilityDigest(), 32)) {
                result = BleApplicationStatus::CapabilityMismatch;
            } else if (!clockWithinSkew(request.requested_at_ms, now_epoch_ms)) {
                result = BleApplicationStatus::Expired;
            } else {
                size_t logical_length = 0;
                if (!buildRegisterLogicalBody(request,
                                              scratch_record_ + protocol::kRecordHeaderBytes,
                                              sizeof(scratch_record_) -
                                                  protocol::kRecordHeaderBytes,
                                              logical_length)) {
                    result = BleApplicationStatus::ResourceLimit;
                } else {
                    RecordHeader proof_header = opened.header;
                    proof_header.body_length = static_cast<uint32_t>(logical_length);
                    if (encodeRecordHeader(proof_header, scratch_record_) != WireStatus::Ok) {
                        result = BleApplicationStatus::InvalidRecord;
                    } else {
                        const size_t proof_length = protocol::kRecordHeaderBytes + logical_length;
                        const ByteSpan proof_parts[] = {
                            {handshake.secureChannelBinding(), 32},
                            {scratch_record_, proof_length},
                        };
                        if (verifyDomainSeparated(
                                handshake.clientIdentityPublicKey(),
                                protocol::kRegisterProofOfPossessionSignatureDomain,
                                proof_parts, 2, request.signature) != CryptoStatus::Ok) {
                            result = BleApplicationStatus::CryptoFailure;
                        } else {
                            uint8_t operation_hash[32] = {};
                            const ByteSpan logical_span = {
                                scratch_record_ + protocol::kRecordHeaderBytes,
                                logical_length,
                            };
                            if (hashDomainSeparated(
                                    protocol::kRegistrationOperationHashDomain,
                                    &logical_span, 1, operation_hash) != CryptoStatus::Ok) {
                                result = BleApplicationStatus::CryptoFailure;
                            } else {
                                int request_index = findRequestResult(*state_,
                                                                     request.operation_id);
                                const PersistentRequestResult *snapshot = nullptr;
                                const PersistentRegistration *status_record = nullptr;
                                if (request_index >= 0) {
                                    PersistentRequestResult &entry =
                                        state_->request_results[request_index];
                                    if (!CryptoProvider::constantTimeEqual(
                                            entry.body_hash, operation_hash, 32)) {
                                        result = BleApplicationStatus::IdempotencyConflict;
                                    } else {
                                        snapshot = &entry;
                                        const PersistentRegistration &candidate =
                                            state_->registrations[entry.record_index];
                                        if (operationOwnsRecord(candidate,
                                                               request.operation_id)) {
                                            status_record = &candidate;
                                        }
                                        result = BleApplicationStatus::Ok;
                                    }
                                } else if (registration_access_ == nullptr ||
                                           !registration_access_->allows(connection.registration_grant) ||
                                           !CryptoProvider::constantTimeEqual(
                                               connection.registration_binding,
                                               handshake.secureChannelBinding(), 32)) {
                                    result = BleApplicationStatus::Forbidden;
                                } else {
                                    int record_index = findRecordByDevice(*state_,
                                                                         request.device_id);
                                    if (record_index >= 0) {
                                        const PersistentRegistration &existing =
                                            state_->registrations[record_index];
                                        if (existing.tombstone ||
                                            existing.state ==
                                                PersistentRegistrationState::Revoked) {
                                            result = BleApplicationStatus::Forbidden;
                                        } else if (existing.state ==
                                                       PersistentRegistrationState::Approved ||
                                                   existing.state ==
                                                       PersistentRegistrationState::Pending) {
                                            result = BleApplicationStatus::InvalidState;
                                        }
                                    }
                                    if (result == BleApplicationStatus::InvalidBody) {
                                        if (record_index < 0) {
                                            for (size_t index = 0;
                                                 index < kPersistentRegistrationCapacity;
                                                 ++index) {
                                                if (!state_->registrations[index].occupied) {
                                                    record_index = static_cast<int>(index);
                                                    break;
                                                }
                                            }
                                        }
                                        request_index = findRequestInsertSlot(*state_);
                                        if (record_index < 0 || request_index < 0) {
                                            result = BleApplicationStatus::ResourceLimit;
                                        } else if (state_->board_revision == UINT64_MAX) {
                                            result = BleApplicationStatus::PersistenceFailure;
                                        } else {
                                            PersistentRegistration &created =
                                                state_->registrations[record_index];
                                            core::FixedBytes<16> registration_id = {};
                                            if (!makeRegistrationId(*state_, registration_id)) {
                                                result = BleApplicationStatus::CryptoFailure;
                                            } else {
                                                memset(&created, 0, sizeof(created));
                                                created.occupied = true;
                                                // The password grant is bound to this authenticated
                                                // channel and the physical registration window above.
                                                // Persist authorization with the registration itself;
                                                // no second SmartThings approval is required.
                                                created.state =
                                                    PersistentRegistrationState::Approved;
                                                created.credential_generation = 1;
                                                created.device_id = request.device_id;
                                                created.active_request_id = request.operation_id;
                                                created.registration_id = registration_id;
                                                created.identity_fingerprint =
                                                    request.identity_fingerprint;
                                                memcpy(created.identity_public_key,
                                                       handshake.clientIdentityPublicKey(), 65);
                                                created.alias = request.alias;
                                                created.status_generation =
                                                    state_->board_revision + 1U;
                                                created.policy_revision = 1;
                                                created.threshold_mm =
                                                    kDefaultPresenceThresholdMm;
                                                memcpy(created.capability_digest,
                                                       request.capability_digest, 32);
                                                created.updated_at_ms = now_epoch_ms;
                                                created.pending_expires_at_ms = 0;
                                                state_->board_revision =
                                                    created.status_generation;
                                                PersistentRequestResult &entry =
                                                    state_->request_results[request_index];
                                                memset(&entry, 0, sizeof(entry));
                                                entry.occupied = true;
                                                entry.request_id = request.operation_id;
                                                memcpy(entry.body_hash, operation_hash, 32);
                                                entry.result_code = kRequestResultRegistered;
                                                entry.result_generation =
                                                    state_->board_revision;
                                                copyStatusSnapshot(
                                                    entry, created,
                                                    static_cast<uint8_t>(record_index));
                                                if (!commitOrReload()) {
                                                    result =
                                                        BleApplicationStatus::PersistenceFailure;
                                                } else {
                                                    status_record =
                                                        &state_->registrations[record_index];
                                                    snapshot =
                                                        &state_->request_results[request_index];
                                                    result = BleApplicationStatus::Ok;
                                                }
                                            }
                                        }
                                    }
                                }
                                if (result == BleApplicationStatus::Ok) {
                                    CborWriter writer(response_body_,
                                                      sizeof(response_body_));
                                    if (status_record != nullptr) {
                                        writeStatusBody(
                                            writer, status_record->device_id,
                                            status_record->registration_id,
                                            status_record->state,
                                            status_record->status_generation,
                                            status_record->credential_generation,
                                            status_record->updated_at_ms,
                                            status_record->pending_expires_at_ms,
                                            request.operation_id);
                                    } else if (snapshot != nullptr) {
                                        writeStatusBody(
                                            writer, snapshot->device_id,
                                            snapshot->registration_id,
                                            snapshot->state,
                                            snapshot->status_generation,
                                            snapshot->credential_generation,
                                            snapshot->updated_at_ms,
                                            snapshot->expires_at_ms,
                                            request.operation_id);
                                    }
                                    if (writer.ok()) {
                                        body_length = writer.size();
                                        response_type = static_cast<uint16_t>(
                                            MessageType::RegistrationStatus);
                                        response_flags = static_cast<uint16_t>(
                                            RecordFlag::Response);
                                    } else {
                                        result = BleApplicationStatus::ResourceLimit;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            CryptoProvider::secureZero(computed_capability_digest,
                                       sizeof(computed_capability_digest));
            CryptoProvider::secureZero(&request, sizeof(request));
        }
    } else if (opened.header.message_type ==
               static_cast<uint16_t>(MessageType::StatusQuery)) {
        StatusQueryData query = {};
        if (parseStatusQuery(opened.body, opened.body_length, query)) {
            if (!core::fixedBytesEqual(query.device_id,
                                       handshake.clientDeviceId())) {
                result = BleApplicationStatus::Unauthorized;
            } else {
                const int request_index = findRequestResult(*state_, query.operation_id);
                if (request_index < 0) {
                    result = BleApplicationStatus::NotFound;
                } else {
                    PersistentRequestResult &snapshot =
                        state_->request_results[request_index];
                    if (!core::fixedBytesEqual(snapshot.device_id, query.device_id)) {
                        result = BleApplicationStatus::NotFound;
                    } else {
                        PersistentRegistration *status_record = nullptr;
                        PersistentRegistration &candidate =
                            state_->registrations[snapshot.record_index];
                        if (operationOwnsRecord(candidate, query.operation_id)) {
                            status_record = &candidate;
                            if (candidate.state == PersistentRegistrationState::Pending &&
                                now_epoch_ms > candidate.pending_expires_at_ms) {
                                if (state_->board_revision == UINT64_MAX) {
                                    result = BleApplicationStatus::PersistenceFailure;
                                } else {
                                    candidate.state = PersistentRegistrationState::Expired;
                                    candidate.status_generation = ++state_->board_revision;
                                    candidate.updated_at_ms = now_epoch_ms;
                                    candidate.pending_expires_at_ms = 0;
                                    refreshRequestSnapshots(
                                        *state_, snapshot.record_index, candidate);
                                    if (!commitOrReload()) {
                                        result =
                                            BleApplicationStatus::PersistenceFailure;
                                    }
                                }
                            }
                        }
                        if (result != BleApplicationStatus::PersistenceFailure) {
                            CborWriter writer(response_body_,
                                              sizeof(response_body_));
                            if (status_record != nullptr) {
                                writeStatusBody(
                                    writer, status_record->device_id,
                                    status_record->registration_id,
                                    status_record->state,
                                    status_record->status_generation,
                                    status_record->credential_generation,
                                    status_record->updated_at_ms,
                                    status_record->pending_expires_at_ms,
                                    query.operation_id);
                            } else {
                                writeStatusBody(
                                    writer, snapshot.device_id,
                                    snapshot.registration_id, snapshot.state,
                                    snapshot.status_generation,
                                    snapshot.credential_generation,
                                    snapshot.updated_at_ms,
                                    snapshot.expires_at_ms,
                                    query.operation_id);
                            }
                            if (!writer.ok()) {
                                result = BleApplicationStatus::ResourceLimit;
                            } else {
                                body_length = writer.size();
                                response_type = static_cast<uint16_t>(
                                    MessageType::RegistrationStatus);
                                response_flags = static_cast<uint16_t>(
                                    RecordFlag::Response);
                                result = BleApplicationStatus::Ok;
                            }
                        }
                    }
                }
            }
        }
    } else if (opened.header.message_type ==
               static_cast<uint16_t>(MessageType::SessionRequest)) {
        SessionRequestData request = {};
        if (parseSessionRequest(opened.body, opened.body_length, request)) {
            const int record_index = findRecordByRegistrationId(*state_,
                                                                request.registration_id);
            if (record_index < 0) {
                result = BleApplicationStatus::NotFound;
            } else {
                const PersistentRegistration &registration =
                    state_->registrations[record_index];
                if (!core::fixedBytesEqual(request.device_id,
                                           handshake.clientDeviceId()) ||
                    !core::fixedBytesEqual(registration.device_id,
                                           request.device_id) ||
                    !core::fixedBytesEqual(registration.identity_fingerprint,
                                           handshake.clientIdentityFingerprint()) ||
                    memcmp(registration.identity_public_key,
                           handshake.clientIdentityPublicKey(), 65) != 0) {
                    result = BleApplicationStatus::Unauthorized;
                } else if (!CryptoProvider::constantTimeEqual(
                               request.capability_digest,
                               handshake.clientCapabilityDigest(), 32) ||
                           !handshake.permitsRangingSession(request.address_length,
                               request.channel, request.preamble_index)) {
                    // Enrollment capabilities are an immutable request snapshot.
                    // Permission/toggle changes are bound to a fresh signed handshake;
                    // never turn an old snapshot into current ranging authority.
                    result = BleApplicationStatus::CapabilityMismatch;
                } else if (registration.tombstone ||
                           registration.state !=
                               PersistentRegistrationState::Approved ||
                           registration.credential_generation !=
                               request.credential_generation) {
                    result = BleApplicationStatus::Forbidden;
                } else {
                    clearSession(static_cast<size_t>(record_index));
                    ProductionBleSession &session = sessions_[record_index];
                    uint8_t session_key[16] = {};
                    uint8_t session_id_bytes[4] = {};
                    session.occupied = true;
                    session.record_index = static_cast<uint8_t>(record_index);
                    session.device_id = registration.device_id;
                    session.registration_id = registration.registration_id;
                    session.credential_generation = registration.credential_generation;
                    memcpy(session.owner_channel_binding,
                           handshake.secureChannelBinding(), 32);
                    memcpy(session.phone_address, request.phone_address,
                           request.address_length);
                    session.address_length = request.address_length;
                    session.channel = request.channel;
                    session.preamble_index = request.preamble_index;
                    session.expires_at_ms = core::saturatingAddMilliseconds(
                        now_epoch_ms, kSessionOfferLifetimeMs);
                    session.channel_expires_at_ms = handshake.expiresAtMs();
                    bool generated = randomNonZero(session.session_handle.bytes, 16) &&
                        randomNonZero(session.session_nonce, 32) &&
                        randomNonZero(session_key, 16) &&
                        randomNonZero(session_id_bytes, 4);
                    session.session_id = readBe32(session_id_bytes);
                    for (uint8_t attempt = 0; generated && attempt < 4; ++attempt) {
                        if (!randomNonZero(session.board_address,
                                           session.address_length)) {
                            generated = false;
                            break;
                        }
                        if (memcmp(session.board_address, session.phone_address,
                                   session.address_length) != 0) break;
                        if (attempt == 3) generated = false;
                    }
                    ProvisionedStsConfig config = {};
                    config.session_id = session.session_id;
                    config.channel = session.channel;
                    config.preamble_code_index = session.preamble_index;
                    config.slot_duration_rstu = 2400;
                    memcpy(config.session_key, session_key, 16);
                    if (!generated || session.session_id == 0 ||
                        ProvisionedStsCrypto::derive(config, session.psts) !=
                            PstsStatus::Ok) {
                        result = BleApplicationStatus::CryptoFailure;
                    } else {
                        CborWriter tbs_writer(
                            scratch_record_ + protocol::kRecordHeaderBytes,
                            sizeof(scratch_record_) - protocol::kRecordHeaderBytes);
                        writeSessionOffer(tbs_writer, session, session_key, false);
                        size_t tbs_length = 0;
                        if (!tbs_writer.ok() ||
                            !buildTbsRecord(
                                opened.header,
                                static_cast<uint16_t>(MessageType::SessionOffer),
                                static_cast<uint16_t>(RecordFlag::Encrypted) |
                                    static_cast<uint16_t>(RecordFlag::Response),
                                handshake.secureChannel().nextTransmitSequence(),
                                scratch_record_ + protocol::kRecordHeaderBytes,
                                tbs_writer.size(), scratch_record_,
                                sizeof(scratch_record_), tbs_length)) {
                            result = BleApplicationStatus::ResourceLimit;
                        } else {
                            const ByteSpan offer_tbs = {scratch_record_, tbs_length};
                            if (hashDomainSeparated(
                                    protocol::kSessionOfferHashDomain,
                                    &offer_tbs, 1, session.offer_hash) != CryptoStatus::Ok) {
                                result = BleApplicationStatus::CryptoFailure;
                            } else {
                                CborWriter writer(response_body_,
                                                  sizeof(response_body_));
                                writeSessionOffer(writer, session, session_key, true);
                                if (!writer.ok()) {
                                    result = BleApplicationStatus::ResourceLimit;
                                } else {
                                    body_length = writer.size();
                                    response_type = static_cast<uint16_t>(
                                        MessageType::SessionOffer);
                                    response_flags = static_cast<uint16_t>(
                                        RecordFlag::Response);
                                    result = BleApplicationStatus::Ok;
                                    created_session_index = record_index;
                                }
                            }
                        }
                    }
                    CryptoProvider::secureZero(&config, sizeof(config));
                    CryptoProvider::secureZero(session_key, sizeof(session_key));
                    CryptoProvider::secureZero(session_id_bytes,
                                               sizeof(session_id_bytes));
                    if (result != BleApplicationStatus::Ok) {
                        clearSession(static_cast<size_t>(record_index));
                    }
                }
            }
            CryptoProvider::secureZero(&request, sizeof(request));
        }
    } else if (opened.header.message_type ==
               static_cast<uint16_t>(MessageType::SessionAccept)) {
        SessionAcceptData accept = {};
        if (parseSessionAccept(opened.body, opened.body_length, accept)) {
            int session_index = -1;
            for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
                if (sessions_[index].occupied &&
                    core::fixedBytesEqual(sessions_[index].session_handle,
                                          accept.session_handle)) {
                    session_index = static_cast<int>(index);
                    break;
                }
            }
            if (session_index < 0) {
                result = BleApplicationStatus::NotFound;
            } else {
                ProductionBleSession &session = sessions_[session_index];
                const PersistentRegistration &registration =
                    state_->registrations[session.record_index];
                if (!CryptoProvider::constantTimeEqual(
                        session.owner_channel_binding,
                        handshake.secureChannelBinding(), 32) ||
                    !core::fixedBytesEqual(registration.device_id,
                                           handshake.clientDeviceId())) {
                    result = BleApplicationStatus::Unauthorized;
                } else if (session.accepted || now_epoch_ms > session.expires_at_ms ||
                           !clockWithinSkew(accept.accepted_at_ms, now_epoch_ms)) {
                    result = session.accepted
                        ? BleApplicationStatus::InvalidState
                        : BleApplicationStatus::Expired;
                } else if (accept.credential_generation !=
                               session.credential_generation ||
                           !CryptoProvider::constantTimeEqual(
                               accept.offer_hash, session.offer_hash, 32)) {
                    result = BleApplicationStatus::Forbidden;
                } else {
                    size_t tbs_body_length = 0;
                    if (!buildSessionAcceptTbs(
                            accept,
                            scratch_record_ + protocol::kRecordHeaderBytes,
                            sizeof(scratch_record_) - protocol::kRecordHeaderBytes,
                            tbs_body_length)) {
                        result = BleApplicationStatus::ResourceLimit;
                    } else {
                        size_t tbs_length = 0;
                        if (!buildTbsRecord(
                                opened.header, opened.header.message_type,
                                opened.header.flags, opened.header.sequence,
                                scratch_record_ + protocol::kRecordHeaderBytes,
                                tbs_body_length, scratch_record_,
                                sizeof(scratch_record_), tbs_length)) {
                            result = BleApplicationStatus::ResourceLimit;
                        } else {
                            uint8_t expected_hash[32] = {};
                            const ByteSpan acceptance_tbs = {scratch_record_, tbs_length};
                            if (hashDomainSeparated(
                                    protocol::kSessionAcceptanceHashDomain,
                                    &acceptance_tbs, 1, expected_hash) != CryptoStatus::Ok ||
                                !CryptoProvider::constantTimeEqual(
                                    expected_hash, accept.acceptance_hash, 32)) {
                                result = BleApplicationStatus::CryptoFailure;
                            } else if (next_start_generation_ == UINT64_MAX) {
                                result = BleApplicationStatus::ResourceLimit;
                            } else {
                                const uint64_t start_generation =
                                    next_start_generation_;
                                const uint64_t start_deadline =
                                    core::saturatingAddMilliseconds(
                                        now_epoch_ms, kSessionStartDeadlineMs);
                                CborWriter writer(response_body_,
                                                  sizeof(response_body_));
                                writer.writeMapHeader(5);
                                writer.writeUnsigned(0);
                                writer.writeBytes(session.session_handle.bytes, 16);
                                writer.writeUnsigned(1);
                                writer.writeBytes(session.offer_hash, 32);
                                writer.writeUnsigned(2);
                                writer.writeUnsigned(session.credential_generation);
                                writer.writeUnsigned(3);
                                writer.writeUnsigned(start_generation);
                                writer.writeUnsigned(4);
                                writer.writeUnsigned(start_deadline);
                                if (!writer.ok()) {
                                    result = BleApplicationStatus::ResourceLimit;
                                } else {
                                    body_length = writer.size();
                                    response_type = static_cast<uint16_t>(
                                        MessageType::SessionStart);
                                    response_flags = static_cast<uint16_t>(
                                        RecordFlag::Response);
                                    result = BleApplicationStatus::Ok;
                                    accepted_session_index = session_index;
                                    accepted_start_generation = start_generation;
                                    accepted_start_deadline = start_deadline;
                                }
                            }
                            CryptoProvider::secureZero(expected_hash,
                                                       sizeof(expected_hash));
                        }
                    }
                }
            }
            CryptoProvider::secureZero(&accept, sizeof(accept));
        }
    } else if (opened.header.message_type ==
               static_cast<uint16_t>(MessageType::SessionStop)) {
        SessionStopData stop = {};
        if (parseSessionStop(opened.body, opened.body_length, stop)) {
            int session_index = -1;
            for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
                if (sessions_[index].occupied &&
                    core::fixedBytesEqual(sessions_[index].session_handle,
                                          stop.session_handle)) {
                    session_index = static_cast<int>(index);
                    break;
                }
            }
            if (session_index < 0) {
                result = BleApplicationStatus::NotFound;
            } else if (!CryptoProvider::constantTimeEqual(
                           sessions_[session_index].owner_channel_binding,
                           handshake.secureChannelBinding(), 32)) {
                result = BleApplicationStatus::Unauthorized;
            } else if (!clockWithinSkew(stop.stopped_at_ms, now_epoch_ms)) {
                result = BleApplicationStatus::Expired;
            } else {
                const uint8_t record_index =
                    static_cast<uint8_t>(session_index);
                clearSession(record_index);
                if (ranging_terminator_ == nullptr ||
                    !ranging_terminator_->stopAndZeroizeRecord(record_index)) {
                    // Session material remains revoked locally, but no success
                    // ACK is sealed until the radio barrier confirms TRX-off
                    // and active/desired P-STS zeroization.
                    result = BleApplicationStatus::InvalidState;
                } else {
                    CborWriter writer(response_body_, sizeof(response_body_));
                    writer.writeMapHeader(3);
                    writer.writeUnsigned(0);
                    writer.writeBytes(opened.header.request_id.bytes, 16);
                    writer.writeUnsigned(1);
                    writer.writeUnsigned(opened.header.sequence);
                    writer.writeUnsigned(2);
                    writer.writeUnsigned(stop.stop_generation);
                    if (!writer.ok()) {
                        result = BleApplicationStatus::ResourceLimit;
                    } else {
                        body_length = writer.size();
                        response_type = static_cast<uint16_t>(MessageType::Ack);
                        response_flags = static_cast<uint16_t>(
                            RecordFlag::Response);
                        result = BleApplicationStatus::Ok;
                    }
                }
            }
        }
    } else {
        result = BleApplicationStatus::InvalidRecord;
    }

    if (result != BleApplicationStatus::Ok) {
        CborWriter writer(response_body_, sizeof(response_body_));
        const ErrorCode error = errorForStatus(result);
        const char *detail = safeDetail(result);
        writer.writeMapHeader(5);
        writer.writeUnsigned(0); writer.writeUnsigned(static_cast<uint16_t>(error));
        writer.writeUnsigned(1); writer.writeBytes(opened.header.request_id.bytes, 16);
        writer.writeUnsigned(2); writer.writeText(detail, strlen(detail));
        writer.writeUnsigned(3);
        writer.writeBoolean(result == BleApplicationStatus::ResourceLimit ||
                            result == BleApplicationStatus::PersistenceFailure);
        writer.writeUnsigned(4); writer.writeUnsigned(state_->board_revision);
        if (!writer.ok()) return BleApplicationStatus::ResourceLimit;
        body_length = writer.size();
        response_type = static_cast<uint16_t>(MessageType::Error);
        response_flags = static_cast<uint16_t>(RecordFlag::Response) |
            static_cast<uint16_t>(RecordFlag::Error);
    }

    const uint64_t server_sequence = handshake.secureChannel().nextTransmitSequence();
    const SecureRecordStatus sealed = handshake.secureChannel().seal(
        response_type, response_flags, opened.header.request_id,
        response_body_, body_length, response, response_capacity, response_length
    );
    CryptoProvider::secureZero(plaintext_, opened.body_length);
    CryptoProvider::secureZero(response_body_, body_length);
    if (sealed != SecureRecordStatus::Ok) {
        if (created_session_index >= 0) {
            clearSession(static_cast<size_t>(created_session_index));
        }
        response_length = 0;
        return sealed == SecureRecordStatus::ResourceLimit
            ? BleApplicationStatus::ResourceLimit
            : BleApplicationStatus::CryptoFailure;
    }
    if (accepted_session_index >= 0) {
        ProductionBleSession &session = sessions_[accepted_session_index];
        session.accepted = true;
        session.start_generation = accepted_start_generation;
        session.start_deadline_ms = accepted_start_deadline;
        ++next_start_generation_;
    }
    connection.last_request_sequence = opened.header.sequence;
    connection.last_response_sequence = server_sequence;
    connection.last_request_id = opened.header.request_id;
    return result;
}

BleApplicationStatus BoardBleApplication::applyRegistrationDecision(
    const core::FixedBytes<16> &registration_id,
    uint64_t expected_status_generation,
    RegistrationDecision decision,
    uint64_t now_epoch_ms
) {
    if (state_ == nullptr || now_epoch_ms == 0) return BleApplicationStatus::InvalidArgument;
    const int index = findRecordByRegistrationId(*state_, registration_id);
    if (index < 0) return BleApplicationStatus::NotFound;
    PersistentRegistration &record = state_->registrations[index];
    if (record.tombstone || record.state == PersistentRegistrationState::Revoked) {
        return BleApplicationStatus::Forbidden;
    }
    if (record.status_generation != expected_status_generation ||
        record.state != PersistentRegistrationState::Pending) {
        return BleApplicationStatus::InvalidState;
    }
    if (state_->board_revision == UINT64_MAX) {
        return BleApplicationStatus::PersistenceFailure;
    }
    record.state = decision == RegistrationDecision::Approve
        ? PersistentRegistrationState::Approved
        : decision == RegistrationDecision::Reject
            ? PersistentRegistrationState::Rejected
            : PersistentRegistrationState::Expired;
    record.deleted = false;
    record.credential_generation = decision == RegistrationDecision::Approve ? 1U : 0U;
    record.pending_expires_at_ms = 0;
    record.updated_at_ms = now_epoch_ms;
    record.status_generation = ++state_->board_revision;
    refreshRequestSnapshots(*state_, static_cast<uint8_t>(index), record);
    return commitOrReload() ? BleApplicationStatus::Ok
                            : BleApplicationStatus::PersistenceFailure;
}

BleApplicationStatus BoardBleApplication::revokeRegistration(
    const core::FixedBytes<16> &registration_id,
    uint64_t expected_status_generation,
    uint64_t now_epoch_ms
) {
    if (state_ == nullptr || now_epoch_ms == 0) return BleApplicationStatus::InvalidArgument;
    const int index = findRecordByRegistrationId(*state_, registration_id);
    if (index < 0) return BleApplicationStatus::NotFound;
    PersistentRegistration &record = state_->registrations[index];
    if (record.status_generation != expected_status_generation) {
        return BleApplicationStatus::InvalidState;
    }
    if (record.tombstone && record.state == PersistentRegistrationState::Revoked) {
        return BleApplicationStatus::Ok;
    }
    if (state_->board_revision == UINT64_MAX ||
        record.credential_generation == UINT32_MAX) {
        return BleApplicationStatus::PersistenceFailure;
    }
    record.tombstone = true;
    record.deleted = false;
    record.state = PersistentRegistrationState::Revoked;
    core::clearFixedBytes(record.active_request_id);
    core::clearFixedBytes(record.identity_fingerprint);
    CryptoProvider::secureZero(record.identity_public_key,
                               sizeof(record.identity_public_key));
    core::clearAlias(record.alias);
    CryptoProvider::secureZero(record.capability_digest,
                               sizeof(record.capability_digest));
    record.credential_generation = record.credential_generation == 0
        ? 1U : record.credential_generation + 1U;
    record.threshold_mm = 0;
    record.pending_expires_at_ms = 0;
    record.updated_at_ms = now_epoch_ms;
    record.status_generation = ++state_->board_revision;
    refreshRequestSnapshots(*state_, static_cast<uint8_t>(index), record);
    clearSession(static_cast<size_t>(index));
    return commitOrReload() ? BleApplicationStatus::Ok
                            : BleApplicationStatus::PersistenceFailure;
}

BleApplicationStatus BoardBleApplication::deleteRegistration(
    const core::FixedBytes<16> &registration_id,
    uint64_t expected_status_generation,
    uint64_t now_epoch_ms
) {
    if (state_ == nullptr || now_epoch_ms == 0) {
        return BleApplicationStatus::InvalidArgument;
    }
    const int index = findRecordByRegistrationId(*state_, registration_id);
    if (index < 0) return BleApplicationStatus::NotFound;
    PersistentRegistration &record = state_->registrations[index];
    if (record.status_generation != expected_status_generation) {
        return BleApplicationStatus::InvalidState;
    }
    if (record.tombstone && record.state == PersistentRegistrationState::Revoked) {
        if (record.deleted) return BleApplicationStatus::Ok;
        if (state_->board_revision == UINT64_MAX) {
            return BleApplicationStatus::PersistenceFailure;
        }
        record.deleted = true;
        record.updated_at_ms = now_epoch_ms;
        record.status_generation = ++state_->board_revision;
        refreshRequestSnapshots(*state_, static_cast<uint8_t>(index), record);
        clearSession(static_cast<size_t>(index));
        return commitOrReload() ? BleApplicationStatus::Ok
                                : BleApplicationStatus::PersistenceFailure;
    }
    if (record.state != PersistentRegistrationState::Rejected &&
        record.state != PersistentRegistrationState::Expired) {
        return BleApplicationStatus::Forbidden;
    }
    if (state_->board_revision == UINT64_MAX) {
        return BleApplicationStatus::PersistenceFailure;
    }
    const core::DeviceId device_id = record.device_id;
    const core::FixedBytes<16> saved_registration_id = record.registration_id;
    const uint32_t policy_revision = record.policy_revision == 0
        ? 1U : record.policy_revision;
    const uint64_t status_generation = ++state_->board_revision;
    clearSession(static_cast<size_t>(index));
    CryptoProvider::secureZero(&record, sizeof(record));
    record.occupied = true;
    record.tombstone = true;
    record.deleted = true;
    record.state = PersistentRegistrationState::Revoked;
    record.device_id = device_id;
    record.registration_id = saved_registration_id;
    record.status_generation = status_generation;
    record.credential_generation = 1;
    record.policy_revision = policy_revision;
    record.updated_at_ms = now_epoch_ms;
    refreshRequestSnapshots(*state_, static_cast<uint8_t>(index), record);
    return commitOrReload() ? BleApplicationStatus::Ok
                            : BleApplicationStatus::PersistenceFailure;
}

BleApplicationStatus BoardBleApplication::reclaimDeletedRegistrations(
    const AtomicLanReceiptJournal &receipts,
    bool authenticated_retirement_permitted,
    uint64_t now_epoch_ms,
    size_t &reclaimed
) {
    reclaimed = 0;
    if (state_ == nullptr || now_epoch_ms == 0) return BleApplicationStatus::InvalidArgument;
    if (!authenticated_retirement_permitted || registration_access_ == nullptr ||
        !registration_access_->windowOpen() || !receipts.loaded() ||
        receipts.quarantined() || receipts.hasRetainedEntries() ||
        receipts.record().minor_state != LanMinorTransitionState::ActiveTarget ||
        receipts.record().receipt_epoch != state_->board_epoch ||
        receipts.record().maintenance_admission.occupied) {
        return BleApplicationStatus::Forbidden;
    }
    size_t count = 0;
    for (const auto &record : state_->registrations) {
        if (record.occupied && record.tombstone && record.deleted &&
            record.state == PersistentRegistrationState::Revoked) ++count;
    }
    if (count == 0) return BleApplicationStatus::Ok;
    if (state_->board_revision == UINT64_MAX) return BleApplicationStatus::PersistenceFailure;
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        auto &record = state_->registrations[index];
        if (!record.occupied || !record.tombstone || !record.deleted ||
            record.state != PersistentRegistrationState::Revoked) continue;
        clearSession(index);
        // Request snapshots retain the old registration ID and Revoked result.
        // Old LAN operations keep their exact cached result, never the new
        // occupant of this index. New registrations get a fresh registration ID.
        CryptoProvider::secureZero(&record, sizeof(record));
    }
    ++state_->board_revision;
    if (!commitOrReload()) return BleApplicationStatus::PersistenceFailure;
    reclaimed = count;
    return BleApplicationStatus::Ok;
}

BleApplicationStatus BoardBleApplication::setPresenceThreshold(
    const core::FixedBytes<16> &registration_id,
    uint64_t expected_status_generation,
    uint32_t threshold_mm,
    uint64_t now_epoch_ms
) {
    core::PresenceConfig ignored = {};
    if (state_ == nullptr || now_epoch_ms == 0 ||
        !makeProductionPresenceConfig(threshold_mm, ignored)) {
        return BleApplicationStatus::InvalidArgument;
    }
    const int index = findRecordByRegistrationId(*state_, registration_id);
    if (index < 0) return BleApplicationStatus::NotFound;
    PersistentRegistration &record = state_->registrations[index];
    if (record.tombstone || record.state != PersistentRegistrationState::Approved) {
        return BleApplicationStatus::Forbidden;
    }
    if (record.status_generation != expected_status_generation ||
        state_->board_revision == UINT64_MAX || record.policy_revision == UINT32_MAX) {
        return BleApplicationStatus::InvalidState;
    }
    record.threshold_mm = threshold_mm;
    ++record.policy_revision;
    record.updated_at_ms = now_epoch_ms;
    record.status_generation = ++state_->board_revision;
    refreshRequestSnapshots(*state_, static_cast<uint8_t>(index), record);
    return commitOrReload() ? BleApplicationStatus::Ok
                            : BleApplicationStatus::PersistenceFailure;
}

void BoardBleApplication::disconnect(const BoardBleHandshake &handshake) {
    if (channel_renewal_ != nullptr) channel_renewal_->cancel(handshake.secureChannelBinding());
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        if (sessions_[index].occupied && CryptoProvider::constantTimeEqual(
                sessions_[index].owner_channel_binding,
                handshake.secureChannelBinding(), 32)) {
            clearSession(index);
            if (ranging_terminator_ != nullptr) {
                (void)ranging_terminator_->stopAndZeroizeRecord(
                    static_cast<uint8_t>(index));
            }
        }
    }
}

void BoardBleApplication::expire(uint64_t now_epoch_ms) {
    if (state_ == nullptr) return;
    if (now_epoch_ms == 0) {
        // Wall-clock trust loss invalidates every secure-channel lease. Offers
        // are secret-bearing too, while accepted sessions additionally need a
        // synchronous RF/telemetry barrier before the caller proceeds.
        for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
            const bool stop_ranging = sessions_[index].occupied &&
                sessions_[index].accepted;
            if (!sessions_[index].occupied) continue;
            clearSession(index);
            if (stop_ranging && ranging_terminator_ != nullptr) {
                (void)ranging_terminator_->stopAndZeroizeRecord(
                    static_cast<uint8_t>(index));
            }
        }
        return;
    }
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        const ProductionBleSession &session = sessions_[index];
        const bool offer_expired = session.occupied && !session.accepted &&
            now_epoch_ms > session.expires_at_ms;
        const bool start_expired = session.occupied && session.accepted &&
            session.start_deadline_ms != 0 &&
            now_epoch_ms > session.start_deadline_ms;
        const bool channel_expired = session.occupied &&
            (session.channel_expires_at_ms == 0 ||
             now_epoch_ms > session.channel_expires_at_ms);
        if (offer_expired) {
            clearSession(index);
        } else if (start_expired || channel_expired) {
            clearSession(index);
            if (ranging_terminator_ != nullptr) {
                (void)ranging_terminator_->stopAndZeroizeRecord(
                    static_cast<uint8_t>(index));
            }
        }
    }
    bool changed = false;
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        PersistentRegistration &record = state_->registrations[index];
        if (!record.occupied || record.tombstone ||
            record.state != PersistentRegistrationState::Pending ||
            now_epoch_ms <= record.pending_expires_at_ms ||
            state_->board_revision == UINT64_MAX) continue;
        record.state = PersistentRegistrationState::Expired;
        record.pending_expires_at_ms = 0;
        record.updated_at_ms = now_epoch_ms;
        record.status_generation = ++state_->board_revision;
        refreshRequestSnapshots(*state_, static_cast<uint8_t>(index), record);
        changed = true;
    }
    if (changed) (void)commitOrReload();
}

bool BoardBleApplication::acknowledgeSessionStarted(
    size_t record_index,
    uint64_t start_generation,
    uint64_t now_epoch_ms
) {
    if (record_index >= kPersistentRegistrationCapacity ||
        start_generation == 0) return false;
    ProductionBleSession &session = sessions_[record_index];
    if (!session.occupied || !session.accepted ||
        session.start_generation != start_generation) return false;
    if (now_epoch_ms == 0 || session.channel_expires_at_ms == 0 ||
        now_epoch_ms > session.channel_expires_at_ms) {
        clearSession(record_index);
        if (ranging_terminator_ != nullptr) {
            (void)ranging_terminator_->stopAndZeroizeRecord(
                static_cast<uint8_t>(record_index));
        }
        return false;
    }
    if (session.start_deadline_ms == 0) return true;
    if (now_epoch_ms > session.start_deadline_ms) {
        clearSession(record_index);
        if (ranging_terminator_ != nullptr) {
            (void)ranging_terminator_->stopAndZeroizeRecord(
                static_cast<uint8_t>(record_index));
        }
        return false;
    }
    session.start_deadline_ms = 0;
    return true;
}

const ProductionBleSession *BoardBleApplication::sessionAt(size_t record_index) const {
    if (record_index >= kPersistentRegistrationCapacity ||
        !sessions_[record_index].occupied) return nullptr;
    return &sessions_[record_index];
}

const PersistentState *BoardBleApplication::state() const { return state_; }

BleHandshakeWorkspace BoardBleApplication::handshakeWorkspace() {
    return {plaintext_, sizeof(plaintext_), scratch_record_, sizeof(scratch_record_)};
}

} // namespace production
} // namespace rangelink
