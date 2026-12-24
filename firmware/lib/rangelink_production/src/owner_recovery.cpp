#include "rangelink_production/owner_recovery.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kP256SpkiPrefix[] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00,
};
constexpr uint8_t kDomainTerminator[] = {0};
constexpr uint8_t kOwnerRecoveryMagic[4] = {'O', 'R', 'L', '1'};

bool nonzero(const uint8_t *value, size_t length) {
    if (value == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= value[index];
    return aggregate != 0;
}

bool allzero(const void *value, size_t length) {
    return !nonzero(static_cast<const uint8_t *>(value), length);
}

bool exact(const void *left, const void *right, size_t length) {
    return CryptoProvider::constantTimeEqual(
        static_cast<const uint8_t *>(left),
        static_cast<const uint8_t *>(right), length);
}

bool credentialValid(const ControllerCredentialAuthority &value) {
    return value.key_id != 0 && value.generation != 0 &&
        nonzero(value.credential_id, sizeof(value.credential_id)) &&
        nonzero(value.proof_key, sizeof(value.proof_key));
}

bool credentialZero(const ControllerCredentialAuthority &value) {
    return value.key_id == 0 && value.generation == 0 &&
        allzero(value.credential_id, sizeof(value.credential_id)) &&
        allzero(value.proof_key, sizeof(value.proof_key));
}

void writeU32(uint8_t output[4], uint32_t value) {
    for (size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<uint8_t>(value >> (24U - index * 8U));
    }
}

void writeU16(uint8_t output[2], uint16_t value) {
    output[0] = static_cast<uint8_t>(value >> 8U);
    output[1] = static_cast<uint8_t>(value);
}

void writeU64(uint8_t output[8], uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
    }
}

uint16_t readU16(const uint8_t input[2]) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(input[0]) << 8U) | input[1]);
}

uint32_t readU32(const uint8_t input[4]) {
    uint32_t value = 0;
    for (size_t index = 0; index < 4; ++index) {
        value = (value << 8U) | input[index];
    }
    return value;
}

uint64_t readU64(const uint8_t input[8]) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) {
        value = (value << 8U) | input[index];
    }
    return value;
}

bool credentialExact(
    const ControllerCredentialAuthority &left,
    const ControllerCredentialAuthority &right
) {
    return left.key_id == right.key_id &&
        left.generation == right.generation &&
        exact(left.credential_id, right.credential_id,
              sizeof(left.credential_id)) &&
        exact(left.proof_key, right.proof_key, sizeof(left.proof_key));
}

void writeCredential(
    uint8_t *output,
    size_t &offset,
    const ControllerCredentialAuthority &credential
) {
    memcpy(output + offset, credential.credential_id,
           sizeof(credential.credential_id));
    offset += sizeof(credential.credential_id);
    writeU32(output + offset, credential.key_id);
    offset += 4;
    writeU64(output + offset, credential.generation);
    offset += 8;
    memcpy(output + offset, credential.proof_key, sizeof(credential.proof_key));
    offset += sizeof(credential.proof_key);
}

void readCredential(
    const uint8_t *input,
    size_t &offset,
    ControllerCredentialAuthority &credential
) {
    memcpy(credential.credential_id, input + offset,
           sizeof(credential.credential_id));
    offset += sizeof(credential.credential_id);
    credential.key_id = readU32(input + offset);
    offset += 4;
    credential.generation = readU64(input + offset);
    offset += 8;
    memcpy(credential.proof_key, input + offset, sizeof(credential.proof_key));
    offset += sizeof(credential.proof_key);
}

bool recoveryRequestShapeValid(const OwnerRecoveryRequest &request) {
    return request.window_generation != 0 &&
        request.prior_board_epoch != 0 && request.next_board_epoch != 0 &&
        request.prior_controller_epoch != 0 &&
        request.next_controller_epoch != 0 &&
        nonzero(request.request_id, sizeof(request.request_id)) &&
        nonzero(request.challenge_nonce, sizeof(request.challenge_nonce)) &&
        request.recovery_public_key[0] == 0x04U &&
        nonzero(request.recovery_public_key + 1,
                sizeof(request.recovery_public_key) - 1U) &&
        credentialValid(request.candidate);
}

bool requestBoundToWindow(
    const OwnerRecoveryRecord &current,
    const OwnerRecoveryRequest &request
) {
    return request.window_generation == current.window_generation &&
        exact(request.challenge_nonce, current.challenge_nonce,
              sizeof(current.challenge_nonce)) &&
        request.prior_board_epoch == current.prior_board_epoch &&
        request.prior_controller_epoch == current.prior_controller_epoch &&
        current.prior_board_epoch != UINT64_MAX &&
        current.prior_controller_epoch != UINT64_MAX &&
        request.next_board_epoch == current.prior_board_epoch + 1U &&
        request.next_controller_epoch == current.prior_controller_epoch + 1U;
}

OwnerRecoveryStatus failedAuthentication(
    const OwnerRecoveryRecord &current,
    OwnerRecoveryRecord &output
) {
    if (current.record_generation == UINT64_MAX ||
        current.failed_attempts >= kOwnerRecoveryMaximumFailures) {
        return OwnerRecoveryStatus::GenerationExhausted;
    }
    output = current;
    output.record_generation += 1U;
    output.failed_attempts += 1U;
    if (output.failed_attempts == kOwnerRecoveryMaximumFailures) {
        output.phase = OwnerRecoveryPhase::Locked;
        CryptoProvider::secureZero(
            output.challenge_nonce, sizeof(output.challenge_nonce));
    }
    return OwnerRecoveryStatus::AuthenticationFailureRecorded;
}

} // namespace

bool ownerRecoveryRecordValid(const OwnerRecoveryRecord &record) {
    if (record.record_generation == 0 || record.window_generation == UINT64_MAX ||
        !nonzero(record.board_id, sizeof(record.board_id)) ||
        !nonzero(record.recovery_spki_sha256,
                 sizeof(record.recovery_spki_sha256)) ||
        record.failed_attempts > kOwnerRecoveryMaximumFailures ||
        static_cast<uint8_t>(record.phase) >
            static_cast<uint8_t>(OwnerRecoveryPhase::Finalized)) {
        return false;
    }
    const bool challenge = nonzero(
        record.challenge_nonce, sizeof(record.challenge_nonce));
    const bool request = nonzero(record.request_id, sizeof(record.request_id)) &&
        nonzero(record.request_digest, sizeof(record.request_digest));
    const bool epochs = record.prior_board_epoch != 0 &&
        record.next_board_epoch == record.prior_board_epoch + 1U &&
        record.prior_controller_epoch != 0 &&
        record.next_controller_epoch == record.prior_controller_epoch + 1U;
    if (record.phase == OwnerRecoveryPhase::Closed) {
        return record.failed_attempts < kOwnerRecoveryMaximumFailures &&
            !challenge && !request && credentialZero(record.candidate) &&
            record.prior_board_epoch == 0 && record.next_board_epoch == 0 &&
            record.prior_controller_epoch == 0 &&
            record.next_controller_epoch == 0;
    }
    if (record.phase == OwnerRecoveryPhase::WindowOpen) {
        return record.window_generation != 0 &&
            record.failed_attempts < kOwnerRecoveryMaximumFailures &&
            challenge && !request && credentialZero(record.candidate) &&
            record.prior_board_epoch != 0 &&
            record.prior_controller_epoch != 0 &&
            record.next_board_epoch == 0 &&
            record.next_controller_epoch == 0;
    }
    if (record.phase == OwnerRecoveryPhase::Locked) {
        return record.failed_attempts == kOwnerRecoveryMaximumFailures &&
            !challenge && !request && credentialZero(record.candidate) &&
            record.prior_board_epoch != 0 &&
            record.prior_controller_epoch != 0;
    }
    if (record.phase == OwnerRecoveryPhase::Authorized) {
        return record.failed_attempts < kOwnerRecoveryMaximumFailures &&
            challenge && request && epochs && credentialValid(record.candidate);
    }
    return record.failed_attempts == 0 && !challenge && request && epochs &&
        credentialZero(record.candidate);
}

bool ownerRecoveryRecordsEqual(
    const OwnerRecoveryRecord &left,
    const OwnerRecoveryRecord &right
) {
    return left.record_generation == right.record_generation &&
        left.phase == right.phase &&
        left.failed_attempts == right.failed_attempts &&
        left.window_generation == right.window_generation &&
        left.prior_board_epoch == right.prior_board_epoch &&
        left.next_board_epoch == right.next_board_epoch &&
        left.prior_controller_epoch == right.prior_controller_epoch &&
        left.next_controller_epoch == right.next_controller_epoch &&
        exact(left.board_id, right.board_id, sizeof(left.board_id)) &&
        exact(left.recovery_spki_sha256, right.recovery_spki_sha256,
              sizeof(left.recovery_spki_sha256)) &&
        exact(left.challenge_nonce, right.challenge_nonce,
              sizeof(left.challenge_nonce)) &&
        exact(left.request_id, right.request_id, sizeof(left.request_id)) &&
        exact(left.request_digest, right.request_digest,
              sizeof(left.request_digest)) &&
        ((credentialZero(left.candidate) && credentialZero(right.candidate)) ||
         credentialExact(left.candidate, right.candidate));
}

bool ownerRecoverySuccessorValid(
    const OwnerRecoveryRecord &previous,
    const OwnerRecoveryRecord &candidate
) {
    if (!ownerRecoveryRecordValid(previous) ||
        !ownerRecoveryRecordValid(candidate) ||
        previous.record_generation == UINT64_MAX ||
        candidate.record_generation != previous.record_generation + 1U ||
        !exact(previous.board_id, candidate.board_id,
               sizeof(previous.board_id)) ||
        !exact(previous.recovery_spki_sha256,
               candidate.recovery_spki_sha256,
               sizeof(previous.recovery_spki_sha256))) {
        return false;
    }
    if ((previous.phase == OwnerRecoveryPhase::Closed ||
         previous.phase == OwnerRecoveryPhase::Finalized) &&
        candidate.phase == OwnerRecoveryPhase::WindowOpen) {
        return previous.window_generation != UINT64_MAX &&
            candidate.window_generation == previous.window_generation + 1U &&
            candidate.failed_attempts == 0;
    }
    if (previous.phase == OwnerRecoveryPhase::WindowOpen &&
        candidate.phase == OwnerRecoveryPhase::Closed) {
        OwnerRecoveryRecord expected = previous;
        expected.record_generation += 1U;
        expected.phase = OwnerRecoveryPhase::Closed;
        CryptoProvider::secureZero(
            expected.challenge_nonce, sizeof(expected.challenge_nonce));
        expected.prior_board_epoch = 0;
        expected.prior_controller_epoch = 0;
        return ownerRecoveryRecordsEqual(expected, candidate);
    }
    if (previous.phase == OwnerRecoveryPhase::WindowOpen &&
        (candidate.phase == OwnerRecoveryPhase::WindowOpen ||
         candidate.phase == OwnerRecoveryPhase::Locked)) {
        if (previous.failed_attempts >= kOwnerRecoveryMaximumFailures ||
            candidate.failed_attempts != previous.failed_attempts + 1U) {
            return false;
        }
        OwnerRecoveryRecord expected = previous;
        expected.record_generation += 1U;
        expected.failed_attempts += 1U;
        if (expected.failed_attempts == kOwnerRecoveryMaximumFailures) {
            expected.phase = OwnerRecoveryPhase::Locked;
            CryptoProvider::secureZero(
                expected.challenge_nonce, sizeof(expected.challenge_nonce));
        }
        return ownerRecoveryRecordsEqual(expected, candidate);
    }
    if (previous.phase == OwnerRecoveryPhase::WindowOpen &&
        candidate.phase == OwnerRecoveryPhase::Authorized) {
        return candidate.failed_attempts == previous.failed_attempts &&
            candidate.window_generation == previous.window_generation &&
            exact(candidate.challenge_nonce, previous.challenge_nonce,
                  sizeof(previous.challenge_nonce)) &&
            candidate.prior_board_epoch == previous.prior_board_epoch &&
            candidate.prior_controller_epoch ==
                previous.prior_controller_epoch &&
            candidate.next_board_epoch == previous.prior_board_epoch + 1U &&
            candidate.next_controller_epoch ==
                previous.prior_controller_epoch + 1U;
    }
    if (previous.phase == OwnerRecoveryPhase::Authorized &&
        candidate.phase == OwnerRecoveryPhase::Finalized) {
        OwnerRecoveryRecord expected = previous;
        expected.record_generation += 1U;
        expected.phase = OwnerRecoveryPhase::Finalized;
        expected.failed_attempts = 0;
        CryptoProvider::secureZero(
            expected.challenge_nonce, sizeof(expected.challenge_nonce));
        CryptoProvider::secureZero(&expected.candidate,
                                   sizeof(expected.candidate));
        return ownerRecoveryRecordsEqual(expected, candidate);
    }
    return false;
}

OwnerRecoveryStatus encodeOwnerRecoveryRecord(
    const OwnerRecoveryRecord &record,
    uint8_t *output,
    size_t capacity
) {
    if (output == nullptr || capacity < kOwnerRecoveryRecordBytes) {
        return OwnerRecoveryStatus::InvalidArgument;
    }
    if (!ownerRecoveryRecordValid(record)) {
        return OwnerRecoveryStatus::InvalidRecord;
    }
    size_t offset = 0;
    memcpy(output + offset, kOwnerRecoveryMagic, sizeof(kOwnerRecoveryMagic));
    offset += sizeof(kOwnerRecoveryMagic);
    writeU16(output + offset, kOwnerRecoverySchemaVersion);
    offset += 2;
    writeU16(output + offset,
             static_cast<uint16_t>(kOwnerRecoveryRecordBytes));
    offset += 2;
    writeU64(output + offset, record.record_generation);
    offset += 8;
    memcpy(output + offset, record.board_id, sizeof(record.board_id));
    offset += sizeof(record.board_id);
    memcpy(output + offset, record.recovery_spki_sha256,
           sizeof(record.recovery_spki_sha256));
    offset += sizeof(record.recovery_spki_sha256);
    output[offset++] = static_cast<uint8_t>(record.phase);
    output[offset++] = record.failed_attempts;
    output[offset++] = 0;
    output[offset++] = 0;
    writeU64(output + offset, record.window_generation);
    offset += 8;
    memcpy(output + offset, record.challenge_nonce,
           sizeof(record.challenge_nonce));
    offset += sizeof(record.challenge_nonce);
    memcpy(output + offset, record.request_id, sizeof(record.request_id));
    offset += sizeof(record.request_id);
    memcpy(output + offset, record.request_digest,
           sizeof(record.request_digest));
    offset += sizeof(record.request_digest);
    writeU64(output + offset, record.prior_board_epoch);
    offset += 8;
    writeU64(output + offset, record.next_board_epoch);
    offset += 8;
    writeU64(output + offset, record.prior_controller_epoch);
    offset += 8;
    writeU64(output + offset, record.next_controller_epoch);
    offset += 8;
    writeCredential(output, offset, record.candidate);
    if (offset != kOwnerRecoveryRecordBytes - sizeof(uint32_t)) {
        CryptoProvider::secureZero(output, kOwnerRecoveryRecordBytes);
        return OwnerRecoveryStatus::InvalidRecord;
    }
    writeU32(output + offset, crc32(output, offset));
    return OwnerRecoveryStatus::Advanced;
}

OwnerRecoveryStatus decodeOwnerRecoveryRecord(
    const uint8_t *encoded,
    size_t length,
    OwnerRecoveryRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (encoded == nullptr) return OwnerRecoveryStatus::InvalidArgument;
    if (length != kOwnerRecoveryRecordBytes ||
        memcmp(encoded, kOwnerRecoveryMagic, sizeof(kOwnerRecoveryMagic)) != 0 ||
        readU16(encoded + 4) != kOwnerRecoverySchemaVersion ||
        readU16(encoded + 6) != kOwnerRecoveryRecordBytes ||
        readU32(encoded + length - sizeof(uint32_t)) !=
            crc32(encoded, length - sizeof(uint32_t)) ||
        encoded[66] != 0 || encoded[67] != 0) {
        return OwnerRecoveryStatus::InvalidRecord;
    }
    size_t offset = 8;
    output.record_generation = readU64(encoded + offset);
    offset += 8;
    memcpy(output.board_id, encoded + offset, sizeof(output.board_id));
    offset += sizeof(output.board_id);
    memcpy(output.recovery_spki_sha256, encoded + offset,
           sizeof(output.recovery_spki_sha256));
    offset += sizeof(output.recovery_spki_sha256);
    output.phase = static_cast<OwnerRecoveryPhase>(encoded[offset++]);
    output.failed_attempts = encoded[offset++];
    offset += 2;
    output.window_generation = readU64(encoded + offset);
    offset += 8;
    memcpy(output.challenge_nonce, encoded + offset,
           sizeof(output.challenge_nonce));
    offset += sizeof(output.challenge_nonce);
    memcpy(output.request_id, encoded + offset, sizeof(output.request_id));
    offset += sizeof(output.request_id);
    memcpy(output.request_digest, encoded + offset,
           sizeof(output.request_digest));
    offset += sizeof(output.request_digest);
    output.prior_board_epoch = readU64(encoded + offset);
    offset += 8;
    output.next_board_epoch = readU64(encoded + offset);
    offset += 8;
    output.prior_controller_epoch = readU64(encoded + offset);
    offset += 8;
    output.next_controller_epoch = readU64(encoded + offset);
    offset += 8;
    readCredential(encoded, offset, output.candidate);
    if (offset != length - sizeof(uint32_t) ||
        !ownerRecoveryRecordValid(output)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return OwnerRecoveryStatus::InvalidRecord;
    }
    uint8_t canonical[kOwnerRecoveryRecordBytes] = {};
    const bool canonical_match =
        encodeOwnerRecoveryRecord(output, canonical, sizeof(canonical)) ==
            OwnerRecoveryStatus::Advanced &&
        exact(canonical, encoded, sizeof(canonical));
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (!canonical_match) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return OwnerRecoveryStatus::InvalidRecord;
    }
    return OwnerRecoveryStatus::Advanced;
}

namespace {

OwnerRecoveryJournalResult ownerRecoveryJournalResult(
    OwnerRecoveryJournalStatus status
) {
    OwnerRecoveryJournalResult result = {};
    result.status = status;
    result.active_slot = 0xFF;
    result.repair_slot = 0xFF;
    return result;
}

OwnerRecoveryJournalResult scrubRecoveryResult(
    OwnerRecoveryJournalResult result,
    uint8_t *workspace,
    size_t workspace_capacity,
    OwnerRecoveryRecord &first,
    OwnerRecoveryRecord &second
) {
    CryptoProvider::secureZero(&first, sizeof(first));
    CryptoProvider::secureZero(&second, sizeof(second));
    if (workspace != nullptr &&
        workspace_capacity >= kOwnerRecoveryWorkspaceBytes) {
        CryptoProvider::secureZero(workspace, kOwnerRecoveryWorkspaceBytes);
    }
    return result;
}

OwnerRecoveryJournalStatus writeOwnerRecoveryAndVerify(
    OwnerRecoveryBlobStore &store,
    uint8_t slot,
    const uint8_t *image,
    uint8_t *readback
) {
    if (store.writeOwnerRecoverySlot(
            slot, image, kOwnerRecoveryRecordBytes) !=
        OwnerRecoveryStorageStatus::Ok) {
        return OwnerRecoveryJournalStatus::StorageFailure;
    }
    size_t length = 0;
    if (store.readOwnerRecoverySlot(
            slot, readback, kOwnerRecoveryRecordBytes, length) !=
            OwnerRecoveryStorageStatus::Ok ||
        length != kOwnerRecoveryRecordBytes ||
        !exact(image, readback, kOwnerRecoveryRecordBytes)) {
        return OwnerRecoveryJournalStatus::ReadbackFailure;
    }
    OwnerRecoveryRecord decoded = {};
    const OwnerRecoveryStatus decoded_status = decodeOwnerRecoveryRecord(
        readback, length, decoded);
    CryptoProvider::secureZero(&decoded, sizeof(decoded));
    return decoded_status == OwnerRecoveryStatus::Advanced
        ? OwnerRecoveryJournalStatus::Verified
        : OwnerRecoveryJournalStatus::ReadbackFailure;
}

} // namespace

OwnerRecoveryJournalResult recoverOwnerRecoveryJournal(
    OwnerRecoveryBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    OwnerRecoveryJournalResult result = ownerRecoveryJournalResult(
        OwnerRecoveryJournalStatus::InvalidArgument);
    if (workspace == nullptr ||
        workspace_capacity < kOwnerRecoveryWorkspaceBytes ||
        reinterpret_cast<uintptr_t>(workspace) %
                alignof(OwnerRecoveryRecord) != 0) {
        return result;
    }
    OwnerRecoveryRecord &first_record = result.record;
    OwnerRecoveryRecord &second_record =
        *reinterpret_cast<OwnerRecoveryRecord *>(
            workspace + kOwnerRecoveryScratchRecordOffset);
    CryptoProvider::secureZero(&second_record, sizeof(second_record));
    uint8_t *first = workspace;
    uint8_t *second = workspace + kOwnerRecoveryRecordBytes;
    uint8_t *reread = second + kOwnerRecoveryRecordBytes;
    size_t lengths[2] = {};
    const OwnerRecoveryStorageStatus reads[2] = {
        store.readOwnerRecoverySlot(
            0, first, kOwnerRecoveryRecordBytes, lengths[0]),
        store.readOwnerRecoverySlot(
            1, second, kOwnerRecoveryRecordBytes, lengths[1]),
    };
    if (reads[0] == OwnerRecoveryStorageStatus::IoFailure ||
        reads[1] == OwnerRecoveryStorageStatus::IoFailure) {
        result.status = OwnerRecoveryJournalStatus::StorageFailure;
        return scrubRecoveryResult(result, workspace, workspace_capacity,
                                   first_record, second_record);
    }
    const bool empty[2] = {
        reads[0] == OwnerRecoveryStorageStatus::Empty,
        reads[1] == OwnerRecoveryStorageStatus::Empty,
    };
    if (empty[0] && empty[1]) {
        result.status = OwnerRecoveryJournalStatus::Absent;
        return scrubRecoveryResult(result, workspace, workspace_capacity,
                                   first_record, second_record);
    }
    const bool future[2] = {
        !empty[0] && lengths[0] >= 6 &&
            memcmp(first, kOwnerRecoveryMagic, sizeof(kOwnerRecoveryMagic)) == 0 &&
            readU16(first + 4) > kOwnerRecoverySchemaVersion,
        !empty[1] && lengths[1] >= 6 &&
            memcmp(second, kOwnerRecoveryMagic, sizeof(kOwnerRecoveryMagic)) == 0 &&
            readU16(second + 4) > kOwnerRecoverySchemaVersion,
    };
    if (future[0] || future[1]) {
        result.status = OwnerRecoveryJournalStatus::FutureSchema;
        return scrubRecoveryResult(result, workspace, workspace_capacity,
                                   first_record, second_record);
    }
    const OwnerRecoveryStatus decoded[2] = {
        empty[0] ? OwnerRecoveryStatus::InvalidRecord
                 : decodeOwnerRecoveryRecord(first, lengths[0], first_record),
        empty[1] ? OwnerRecoveryStatus::InvalidRecord
                 : decodeOwnerRecoveryRecord(second, lengths[1], second_record),
    };
    const bool valid[2] = {
        decoded[0] == OwnerRecoveryStatus::Advanced,
        decoded[1] == OwnerRecoveryStatus::Advanced,
    };
    uint8_t selected = 0xFF;
    bool repair = false;
    if (valid[0] && valid[1]) {
        if (first_record.record_generation == second_record.record_generation) {
            if (!exact(first, second, kOwnerRecoveryRecordBytes)) {
                result.status = OwnerRecoveryJournalStatus::Divergent;
                return scrubRecoveryResult(result, workspace, workspace_capacity,
                                           first_record, second_record);
            }
            selected = 0;
        } else {
            const uint8_t newer = first_record.record_generation >
                    second_record.record_generation ? 0 : 1;
            const OwnerRecoveryRecord &newer_record = newer == 0
                ? first_record : second_record;
            const OwnerRecoveryRecord &older_record = newer == 0
                ? second_record : first_record;
            if (!ownerRecoverySuccessorValid(older_record, newer_record)) {
                result.status = OwnerRecoveryJournalStatus::GenerationGap;
                return scrubRecoveryResult(result, workspace, workspace_capacity,
                                           first_record, second_record);
            }
            selected = newer;
            repair = true;
        }
    } else if (valid[0] || valid[1]) {
        selected = valid[0] ? 0 : 1;
        repair = true;
    } else {
        result.status = OwnerRecoveryJournalStatus::Corrupt;
        return scrubRecoveryResult(result, workspace, workspace_capacity,
                                   first_record, second_record);
    }
    const uint8_t *selected_image = selected == 0 ? first : second;
    size_t reread_length = 0;
    if (store.readOwnerRecoverySlot(
            selected, reread, kOwnerRecoveryRecordBytes, reread_length) !=
            OwnerRecoveryStorageStatus::Ok ||
        reread_length != kOwnerRecoveryRecordBytes ||
        !exact(selected_image, reread, kOwnerRecoveryRecordBytes)) {
        result.status = OwnerRecoveryJournalStatus::SelectedSlotChanged;
        return scrubRecoveryResult(result, workspace, workspace_capacity,
                                   first_record, second_record);
    }
    result.status = repair ? OwnerRecoveryJournalStatus::RepairRequired
                           : OwnerRecoveryJournalStatus::Verified;
    result.active_slot = selected;
    result.repair_slot = repair ? static_cast<uint8_t>(selected ^ 1U) : 0xFF;
    if (selected == 1) result.record = second_record;
    return scrubRecoveryResult(result, workspace, workspace_capacity,
                               first_record, second_record);
}

OwnerRecoveryJournalStatus initializeOwnerRecoveryMirrors(
    OwnerRecoveryBlobStore &store,
    const OwnerRecoveryRecord &initial,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kOwnerRecoveryWorkspaceBytes ||
        initial.record_generation != 1 ||
        initial.phase != OwnerRecoveryPhase::Closed) {
        return OwnerRecoveryJournalStatus::InvalidArgument;
    }
    const OwnerRecoveryJournalResult existing = recoverOwnerRecoveryJournal(
        store, workspace, workspace_capacity);
    if (existing.status != OwnerRecoveryJournalStatus::Absent) {
        return OwnerRecoveryJournalStatus::TransitionRejected;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kOwnerRecoveryRecordBytes;
    OwnerRecoveryJournalStatus status = OwnerRecoveryJournalStatus::Verified;
    if (encodeOwnerRecoveryRecord(
            initial, image, kOwnerRecoveryRecordBytes) !=
        OwnerRecoveryStatus::Advanced) {
        status = OwnerRecoveryJournalStatus::InvalidArgument;
    }
    if (status == OwnerRecoveryJournalStatus::Verified) {
        status = writeOwnerRecoveryAndVerify(store, 0, image, readback);
    }
    if (status == OwnerRecoveryJournalStatus::Verified) {
        status = writeOwnerRecoveryAndVerify(store, 1, image, readback);
    }
    CryptoProvider::secureZero(workspace, kOwnerRecoveryWorkspaceBytes);
    return status;
}

OwnerRecoveryJournalStatus repairOwnerRecoveryMirror(
    OwnerRecoveryBlobStore &store,
    const OwnerRecoveryJournalResult &recovery,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kOwnerRecoveryWorkspaceBytes ||
        recovery.status != OwnerRecoveryJournalStatus::RepairRequired ||
        recovery.active_slot > 1 || recovery.repair_slot > 1 ||
        recovery.active_slot == recovery.repair_slot ||
        !ownerRecoveryRecordValid(recovery.record)) {
        return OwnerRecoveryJournalStatus::InvalidArgument;
    }
    const OwnerRecoveryJournalResult fresh = recoverOwnerRecoveryJournal(
        store, workspace, workspace_capacity);
    if (fresh.status != OwnerRecoveryJournalStatus::RepairRequired ||
        fresh.active_slot != recovery.active_slot ||
        fresh.repair_slot != recovery.repair_slot ||
        !ownerRecoveryRecordsEqual(fresh.record, recovery.record)) {
        return OwnerRecoveryJournalStatus::SelectedSlotChanged;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kOwnerRecoveryRecordBytes;
    OwnerRecoveryJournalStatus status = OwnerRecoveryJournalStatus::Verified;
    if (encodeOwnerRecoveryRecord(
            fresh.record, image, kOwnerRecoveryRecordBytes) !=
        OwnerRecoveryStatus::Advanced) {
        status = OwnerRecoveryJournalStatus::InvalidArgument;
    }
    if (status == OwnerRecoveryJournalStatus::Verified) {
        status = writeOwnerRecoveryAndVerify(
            store, fresh.repair_slot, image, readback);
    }
    CryptoProvider::secureZero(workspace, kOwnerRecoveryWorkspaceBytes);
    if (status != OwnerRecoveryJournalStatus::Verified) return status;
    const OwnerRecoveryJournalResult repaired = recoverOwnerRecoveryJournal(
        store, workspace, workspace_capacity);
    return repaired.status == OwnerRecoveryJournalStatus::Verified &&
        ownerRecoveryRecordsEqual(repaired.record, recovery.record)
        ? OwnerRecoveryJournalStatus::Verified
        : OwnerRecoveryJournalStatus::ReadbackFailure;
}

OwnerRecoveryJournalStatus commitOwnerRecoverySuccessor(
    OwnerRecoveryBlobStore &store,
    const OwnerRecoveryRecord &expected,
    const OwnerRecoveryRecord &candidate,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kOwnerRecoveryWorkspaceBytes ||
        !ownerRecoverySuccessorValid(expected, candidate)) {
        return OwnerRecoveryJournalStatus::TransitionRejected;
    }
    OwnerRecoveryJournalResult current = recoverOwnerRecoveryJournal(
        store, workspace, workspace_capacity);
    if (current.status == OwnerRecoveryJournalStatus::RepairRequired) {
        const OwnerRecoveryJournalStatus repaired = repairOwnerRecoveryMirror(
            store, current, workspace, workspace_capacity);
        if (repaired != OwnerRecoveryJournalStatus::Verified) return repaired;
        current = recoverOwnerRecoveryJournal(
            store, workspace, workspace_capacity);
    }
    if (current.status != OwnerRecoveryJournalStatus::Verified ||
        !ownerRecoveryRecordsEqual(current.record, expected)) {
        return OwnerRecoveryJournalStatus::SelectedSlotChanged;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kOwnerRecoveryRecordBytes;
    OwnerRecoveryJournalStatus status = OwnerRecoveryJournalStatus::Verified;
    if (encodeOwnerRecoveryRecord(
            candidate, image, kOwnerRecoveryRecordBytes) !=
        OwnerRecoveryStatus::Advanced) {
        status = OwnerRecoveryJournalStatus::InvalidArgument;
    }
    const uint8_t target = current.active_slot ^ 1U;
    if (status == OwnerRecoveryJournalStatus::Verified) {
        status = writeOwnerRecoveryAndVerify(store, target, image, readback);
    }
    CryptoProvider::secureZero(workspace, kOwnerRecoveryWorkspaceBytes);
    if (status != OwnerRecoveryJournalStatus::Verified) return status;
    current = recoverOwnerRecoveryJournal(store, workspace, workspace_capacity);
    return current.status == OwnerRecoveryJournalStatus::RepairRequired &&
        ownerRecoveryRecordsEqual(current.record, candidate)
        ? OwnerRecoveryJournalStatus::Verified
        : OwnerRecoveryJournalStatus::ReadbackFailure;
}

OwnerRecoveryStatus initializeOwnerRecovery(
    const uint8_t board_id[16],
    const uint8_t recovery_spki_sha256[32],
    OwnerRecoveryRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!nonzero(board_id, 16) || !nonzero(recovery_spki_sha256, 32)) {
        return OwnerRecoveryStatus::InvalidArgument;
    }
    output.record_generation = 1;
    memcpy(output.board_id, board_id, sizeof(output.board_id));
    memcpy(output.recovery_spki_sha256, recovery_spki_sha256,
           sizeof(output.recovery_spki_sha256));
    output.phase = OwnerRecoveryPhase::Closed;
    return ownerRecoveryRecordValid(output)
        ? OwnerRecoveryStatus::Advanced
        : OwnerRecoveryStatus::InvalidRecord;
}

OwnerRecoveryStatus openOwnerRecoveryWindow(
    const OwnerRecoveryRecord &current,
    const uint8_t challenge_nonce[16],
    uint64_t prior_board_epoch,
    uint64_t prior_controller_epoch,
    OwnerRecoveryRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!ownerRecoveryRecordValid(current) || !nonzero(challenge_nonce, 16) ||
        prior_board_epoch == 0 || prior_controller_epoch == 0) {
        return OwnerRecoveryStatus::InvalidArgument;
    }
    if (current.phase == OwnerRecoveryPhase::Locked) {
        return OwnerRecoveryStatus::Locked;
    }
    if (current.phase != OwnerRecoveryPhase::Closed &&
        current.phase != OwnerRecoveryPhase::Finalized) {
        return OwnerRecoveryStatus::InvalidState;
    }
    if (current.record_generation == UINT64_MAX ||
        current.window_generation == UINT64_MAX) {
        return OwnerRecoveryStatus::GenerationExhausted;
    }
    output = current;
    output.record_generation += 1U;
    output.window_generation += 1U;
    output.phase = OwnerRecoveryPhase::WindowOpen;
    output.failed_attempts = 0;
    memcpy(output.challenge_nonce, challenge_nonce,
           sizeof(output.challenge_nonce));
    CryptoProvider::secureZero(output.request_id, sizeof(output.request_id));
    CryptoProvider::secureZero(
        output.request_digest, sizeof(output.request_digest));
    output.prior_board_epoch = prior_board_epoch;
    output.next_board_epoch = 0;
    output.prior_controller_epoch = prior_controller_epoch;
    output.next_controller_epoch = 0;
    CryptoProvider::secureZero(&output.candidate, sizeof(output.candidate));
    return ownerRecoveryRecordValid(output)
        ? OwnerRecoveryStatus::Advanced
        : OwnerRecoveryStatus::InvalidRecord;
}

OwnerRecoveryStatus closeInterruptedOwnerRecoveryWindow(
    const OwnerRecoveryRecord &current,
    OwnerRecoveryRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!ownerRecoveryRecordValid(current)) {
        return OwnerRecoveryStatus::InvalidRecord;
    }
    if (current.phase != OwnerRecoveryPhase::WindowOpen) {
        output = current;
        return OwnerRecoveryStatus::Idempotent;
    }
    if (current.record_generation == UINT64_MAX) {
        return OwnerRecoveryStatus::GenerationExhausted;
    }
    output = current;
    output.record_generation += 1U;
    output.phase = OwnerRecoveryPhase::Closed;
    CryptoProvider::secureZero(
        output.challenge_nonce, sizeof(output.challenge_nonce));
    output.prior_board_epoch = 0;
    output.prior_controller_epoch = 0;
    return ownerRecoveryRecordValid(output)
        ? OwnerRecoveryStatus::Advanced
        : OwnerRecoveryStatus::InvalidRecord;
}

OwnerRecoveryStatus computeOwnerRecoveryRequestDigest(
    const uint8_t board_id[16],
    const OwnerRecoveryRequest &request,
    uint8_t output[32]
) {
    if (output != nullptr) CryptoProvider::secureZero(output, 32);
    if (!nonzero(board_id, 16) || output == nullptr ||
        !recoveryRequestShapeValid(request)) {
        return OwnerRecoveryStatus::InvalidArgument;
    }
    uint8_t preimage[192] = {};
    size_t offset = 0;
    const auto append = [&preimage, &offset](
        const uint8_t *value, size_t length) -> bool {
        if (value == nullptr || length > sizeof(preimage) - offset) return false;
        memcpy(preimage + offset, value, length);
        offset += length;
        return true;
    };
    uint8_t encoded[8] = {};
    const size_t domain_length = strlen(kOwnerRecoveryProofDomain);
    bool built = append(
            reinterpret_cast<const uint8_t *>(kOwnerRecoveryProofDomain),
            domain_length) &&
        append(kDomainTerminator, sizeof(kDomainTerminator)) &&
        append(board_id, 16);
#define RL_OWNER_APPEND_U64(value) \
    do { \
        writeU64(encoded, (value)); \
        built = built && append(encoded, 8); \
    } while (false)
    RL_OWNER_APPEND_U64(request.window_generation);
    built = built && append(request.request_id, sizeof(request.request_id)) &&
        append(request.challenge_nonce, sizeof(request.challenge_nonce));
    RL_OWNER_APPEND_U64(request.prior_board_epoch);
    RL_OWNER_APPEND_U64(request.next_board_epoch);
    RL_OWNER_APPEND_U64(request.prior_controller_epoch);
    RL_OWNER_APPEND_U64(request.next_controller_epoch);
    built = built && append(
        request.candidate.credential_id,
        sizeof(request.candidate.credential_id));
    uint8_t encoded_key_id[4] = {};
    writeU32(encoded_key_id, request.candidate.key_id);
    built = built && append(encoded_key_id, sizeof(encoded_key_id));
    RL_OWNER_APPEND_U64(request.candidate.generation);
#undef RL_OWNER_APPEND_U64
    built = built && append(
        request.candidate.proof_key, sizeof(request.candidate.proof_key));
    const ByteSpan part = {preimage, offset};
    const CryptoStatus status = built
        ? CryptoProvider::sha256(&part, 1, output)
        : CryptoStatus::ResourceLimit;
    CryptoProvider::secureZero(preimage, sizeof(preimage));
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    CryptoProvider::secureZero(encoded_key_id, sizeof(encoded_key_id));
    return status == CryptoStatus::Ok
        ? OwnerRecoveryStatus::Advanced
        : OwnerRecoveryStatus::CryptoFailure;
}

OwnerRecoveryStatus authorizeOwnerRecovery(
    const OwnerRecoveryRecord &current,
    const OwnerRecoveryRequest &request,
    OwnerRecoveryRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!ownerRecoveryRecordValid(current) ||
        current.phase != OwnerRecoveryPhase::WindowOpen ||
        !recoveryRequestShapeValid(request) ||
        !requestBoundToWindow(current, request)) {
        return OwnerRecoveryStatus::InvalidArgument;
    }
    uint8_t spki_digest[32] = {};
    const ByteSpan spki[] = {
        {kP256SpkiPrefix, sizeof(kP256SpkiPrefix)},
        {request.recovery_public_key, sizeof(request.recovery_public_key)},
    };
    uint8_t request_digest[32] = {};
    const bool digest_ok = CryptoProvider::sha256(
            spki, sizeof(spki) / sizeof(spki[0]), spki_digest) ==
            CryptoStatus::Ok &&
        computeOwnerRecoveryRequestDigest(
            current.board_id, request, request_digest) ==
            OwnerRecoveryStatus::Advanced;
    const ByteSpan signed_digest[] = {{request_digest, sizeof(request_digest)}};
    const bool authenticated = digest_ok &&
        exact(spki_digest, current.recovery_spki_sha256,
              sizeof(spki_digest)) &&
        CryptoProvider::p256VerifyRawLowS(
            request.recovery_public_key, signed_digest, 1,
            request.signature) == CryptoStatus::Ok;
    CryptoProvider::secureZero(spki_digest, sizeof(spki_digest));
    if (!authenticated) {
        CryptoProvider::secureZero(request_digest, sizeof(request_digest));
        return failedAuthentication(current, output);
    }
    if (current.record_generation == UINT64_MAX) {
        CryptoProvider::secureZero(request_digest, sizeof(request_digest));
        return OwnerRecoveryStatus::GenerationExhausted;
    }
    output = current;
    output.record_generation += 1U;
    output.phase = OwnerRecoveryPhase::Authorized;
    memcpy(output.request_id, request.request_id, sizeof(output.request_id));
    memcpy(output.request_digest, request_digest, sizeof(output.request_digest));
    output.prior_board_epoch = request.prior_board_epoch;
    output.next_board_epoch = request.next_board_epoch;
    output.prior_controller_epoch = request.prior_controller_epoch;
    output.next_controller_epoch = request.next_controller_epoch;
    output.candidate = request.candidate;
    CryptoProvider::secureZero(request_digest, sizeof(request_digest));
    return ownerRecoveryRecordValid(output)
        ? OwnerRecoveryStatus::Advanced
        : OwnerRecoveryStatus::InvalidRecord;
}

namespace {

OwnerRecoveryStatus validateOwnerRecoveryStateTransition(
    const PersistentState &current,
    const OwnerRecoveryRecord &authorized
) {
    if (!ownerRecoveryRecordValid(authorized) ||
        authorized.phase != OwnerRecoveryPhase::Authorized ||
        current.board_epoch != authorized.prior_board_epoch ||
        !current.pairing.pairing_provisioned ||
        current.pairing.epoch != authorized.prior_controller_epoch ||
        !exact(current.provisioning.board_id.bytes, authorized.board_id,
               sizeof(authorized.board_id)) ||
        current.board_epoch == UINT64_MAX ||
        current.pairing.epoch == UINT64_MAX ||
        current.pairing.credential_generation == UINT64_MAX ||
        authorized.next_board_epoch != current.board_epoch + 1U ||
        authorized.next_controller_epoch != current.pairing.epoch + 1U ||
        authorized.candidate.generation !=
            current.pairing.credential_generation + 1U ||
        authorized.candidate.key_id <= current.pairing.key_id ||
        current.storage_generation == UINT64_MAX ||
        current.board_revision > UINT64_MAX -
            (kPersistentRegistrationCapacity + 1U)) {
        return OwnerRecoveryStatus::InvalidState;
    }
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        const PersistentRegistration &record = current.registrations[index];
        if (record.occupied &&
            (record.status_generation == UINT64_MAX ||
             record.credential_generation == UINT32_MAX ||
             record.updated_at_ms == UINT64_MAX)) {
            return OwnerRecoveryStatus::GenerationExhausted;
        }
    }
    return OwnerRecoveryStatus::Advanced;
}

void mutateOwnerRecoveredPersistentState(
    PersistentState &output,
    const OwnerRecoveryRecord &authorized
) {
    // AtomicPersistentStore::commit owns the storage-generation increment.
    // Advancing it here would skip a generation and make recovery semantics
    // depend on whether this pure builder or the store performed the write.
    output.board_epoch = authorized.next_board_epoch;
    output.board_revision += 1U;
    output.pairing.pairing_provisioned = true;
    memcpy(output.pairing.credential_id.bytes,
           authorized.candidate.credential_id,
           sizeof(output.pairing.credential_id.bytes));
    memcpy(output.pairing.token_verifier,
           authorized.candidate.proof_key,
           sizeof(output.pairing.token_verifier));
    output.pairing.key_id = authorized.candidate.key_id;
    output.pairing.epoch = authorized.next_controller_epoch;
    output.pairing.credential_generation = authorized.candidate.generation;
    output.pairing.next_receive_sequence = 1;
    output.pairing.next_transmit_sequence = 1;
    memset(output.request_results, 0, sizeof(output.request_results));
    memset(output.lan_operation_results, 0, sizeof(output.lan_operation_results));
    memset(output.lan_results, 0, sizeof(output.lan_results));
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        PersistentRegistration &record = output.registrations[index];
        if (!record.occupied) continue;
        record.tombstone = true;
        record.deleted = false;
        record.state = PersistentRegistrationState::Revoked;
        core::clearFixedBytes(record.active_request_id);
        core::clearFixedBytes(record.identity_fingerprint);
        CryptoProvider::secureZero(
            record.identity_public_key, sizeof(record.identity_public_key));
        core::clearAlias(record.alias);
        CryptoProvider::secureZero(
            record.capability_digest, sizeof(record.capability_digest));
        record.credential_generation = record.credential_generation == 0
            ? 1U : record.credential_generation + 1U;
        record.threshold_mm = 0;
        record.pending_expires_at_ms = 0;
        record.last_seen_ms = 0;
        record.updated_at_ms += 1U;
        record.status_generation = ++output.board_revision;
    }
}

} // namespace

OwnerRecoveryStatus buildOwnerRecoveredPersistentState(
    const PersistentState &current,
    const OwnerRecoveryRecord &authorized,
    PersistentState &output
) {
    if (&current == &output) {
        return applyOwnerRecoveredPersistentStateInPlace(output, authorized);
    }
    CryptoProvider::secureZero(&output, sizeof(output));
    const OwnerRecoveryStatus validated =
        validateOwnerRecoveryStateTransition(current, authorized);
    if (validated != OwnerRecoveryStatus::Advanced) return validated;
    output = current;
    mutateOwnerRecoveredPersistentState(output, authorized);
    return OwnerRecoveryStatus::Advanced;
}

OwnerRecoveryStatus applyOwnerRecoveredPersistentStateInPlace(
    PersistentState &state,
    const OwnerRecoveryRecord &authorized
) {
    const OwnerRecoveryStatus validated =
        validateOwnerRecoveryStateTransition(state, authorized);
    if (validated != OwnerRecoveryStatus::Advanced) return validated;
    mutateOwnerRecoveredPersistentState(state, authorized);
    return OwnerRecoveryStatus::Advanced;
}

bool ownerRecoveredPersistentStateMatches(
    const PersistentState &state,
    const OwnerRecoveryRecord &authorized
) {
    if (!ownerRecoveryRecordValid(authorized) ||
        authorized.phase != OwnerRecoveryPhase::Authorized ||
        !state.pairing.pairing_provisioned ||
        state.board_epoch != authorized.next_board_epoch ||
        state.pairing.epoch != authorized.next_controller_epoch ||
        state.pairing.key_id != authorized.candidate.key_id ||
        state.pairing.credential_generation !=
            authorized.candidate.generation ||
        !exact(state.provisioning.board_id.bytes, authorized.board_id,
               sizeof(authorized.board_id)) ||
        !exact(state.pairing.credential_id.bytes,
               authorized.candidate.credential_id,
               sizeof(authorized.candidate.credential_id)) ||
        !exact(state.pairing.token_verifier,
               authorized.candidate.proof_key,
               sizeof(authorized.candidate.proof_key)) ||
        state.pairing.next_receive_sequence != 1 ||
        state.pairing.next_transmit_sequence != 1 ||
        !allzero(state.request_results, sizeof(state.request_results)) ||
        !allzero(state.lan_operation_results,
                 sizeof(state.lan_operation_results)) ||
        !allzero(state.lan_results, sizeof(state.lan_results))) {
        return false;
    }
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        const PersistentRegistration &record = state.registrations[index];
        if (!record.occupied) continue;
        if (!record.tombstone || record.deleted ||
            record.state != PersistentRegistrationState::Revoked ||
            !core::fixedBytesAreZero(record.active_request_id) ||
            !core::fixedBytesAreZero(record.identity_fingerprint) ||
            !allzero(record.identity_public_key,
                     sizeof(record.identity_public_key)) ||
            record.alias.byte_length != 0 || record.alias.scalar_count != 0 ||
            record.alias.nfc_asserted ||
            !allzero(record.alias.bytes, sizeof(record.alias.bytes)) ||
            !allzero(record.capability_digest,
                     sizeof(record.capability_digest)) ||
            record.threshold_mm != 0 || record.pending_expires_at_ms != 0 ||
            record.last_seen_ms != 0) {
            return false;
        }
    }
    return true;
}

OwnerRecoveryStatus finalizeOwnerRecovery(
    const OwnerRecoveryRecord &authorized,
    OwnerRecoveryRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!ownerRecoveryRecordValid(authorized) ||
        authorized.phase != OwnerRecoveryPhase::Authorized) {
        return OwnerRecoveryStatus::InvalidState;
    }
    if (authorized.record_generation == UINT64_MAX) {
        return OwnerRecoveryStatus::GenerationExhausted;
    }
    output = authorized;
    output.record_generation += 1U;
    output.phase = OwnerRecoveryPhase::Finalized;
    output.failed_attempts = 0;
    CryptoProvider::secureZero(
        output.challenge_nonce, sizeof(output.challenge_nonce));
    CryptoProvider::secureZero(&output.candidate, sizeof(output.candidate));
    return ownerRecoveryRecordValid(output)
        ? OwnerRecoveryStatus::Advanced
        : OwnerRecoveryStatus::InvalidRecord;
}

OwnerRecoveryJournalStatus applyOwnerRecoveryToControllerRotation(
    ControllerRotationBlobStore &store,
    const OwnerRecoveryRecord &authorized,
    uint8_t *workspace,
    size_t workspace_capacity,
    ControllerRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!ownerRecoveryRecordValid(authorized) ||
        authorized.phase != OwnerRecoveryPhase::Authorized ||
        workspace == nullptr ||
        workspace_capacity < kControllerRotationWorkspaceBytes) {
        return OwnerRecoveryJournalStatus::InvalidArgument;
    }
    ControllerRotationRecovery recovery = recoverControllerRotation(
        store, workspace, workspace_capacity);
    if (recovery.status == ControllerRotationRecoveryStatus::RepairRequired) {
        if (repairControllerRotationMirror(
                store, recovery, workspace, workspace_capacity) !=
            ControllerRotationRecoveryStatus::Verified) {
            return OwnerRecoveryJournalStatus::StorageFailure;
        }
        recovery = recoverControllerRotation(
            store, workspace, workspace_capacity);
    }
    if (recovery.status != ControllerRotationRecoveryStatus::Verified ||
        !exact(recovery.record.board_id, authorized.board_id,
               sizeof(authorized.board_id)) ||
        (recovery.record.controller_epoch == authorized.next_controller_epoch &&
         recovery.record.phase == ControllerRotationPhase::Finalized &&
         credentialExact(recovery.record.active, authorized.candidate) &&
         exact(recovery.record.terminal_rotation_id, authorized.request_id,
               sizeof(authorized.request_id)) &&
         exact(recovery.record.terminal_rotation_hash,
               authorized.request_digest,
               sizeof(authorized.request_digest)))) {
        if (recovery.status == ControllerRotationRecoveryStatus::Verified &&
            exact(recovery.record.board_id, authorized.board_id,
                  sizeof(authorized.board_id)) &&
            recovery.record.controller_epoch ==
                authorized.next_controller_epoch &&
            recovery.record.phase == ControllerRotationPhase::Finalized &&
            credentialExact(recovery.record.active, authorized.candidate) &&
            exact(recovery.record.terminal_rotation_id,
                  authorized.request_id, sizeof(authorized.request_id)) &&
            exact(recovery.record.terminal_rotation_hash,
                  authorized.request_digest,
                  sizeof(authorized.request_digest))) {
            output = recovery.record;
            CryptoProvider::secureZero(&recovery, sizeof(recovery));
            return OwnerRecoveryJournalStatus::Verified;
        }
        CryptoProvider::secureZero(&recovery, sizeof(recovery));
        return OwnerRecoveryJournalStatus::TransitionRejected;
    }
    if (recovery.record.controller_epoch != authorized.prior_controller_epoch ||
        (recovery.record.phase != ControllerRotationPhase::Stable &&
         recovery.record.phase != ControllerRotationPhase::Finalized) ||
        recovery.record.active.generation == UINT64_MAX ||
        authorized.candidate.generation !=
            recovery.record.active.generation + 1U ||
        authorized.candidate.key_id <= recovery.record.active.key_id) {
        CryptoProvider::secureZero(&recovery, sizeof(recovery));
        return OwnerRecoveryJournalStatus::TransitionRejected;
    }
    // `output` is caller-owned working memory. Build the successor there so
    // the loop task never carries a second ControllerRotationRecord.
    output.record_generation = recovery.record.record_generation + 1U;
    memcpy(output.board_id, authorized.board_id, sizeof(output.board_id));
    output.controller_epoch = authorized.next_controller_epoch;
    output.phase = ControllerRotationPhase::Finalized;
    output.active = authorized.candidate;
    memcpy(output.terminal_rotation_id, authorized.request_id,
           sizeof(output.terminal_rotation_id));
    memcpy(output.terminal_rotation_hash, authorized.request_digest,
           sizeof(output.terminal_rotation_hash));
    if (!controllerRotationSuccessorValid(recovery.record, output) ||
        commitControllerRotationSuccessor(
            store, recovery.record, output, workspace, workspace_capacity) !=
            ControllerRotationRecoveryStatus::Verified) {
        CryptoProvider::secureZero(&output, sizeof(output));
        CryptoProvider::secureZero(&recovery, sizeof(recovery));
        return OwnerRecoveryJournalStatus::StorageFailure;
    }
    recovery = recoverControllerRotation(store, workspace, workspace_capacity);
    if (recovery.status == ControllerRotationRecoveryStatus::RepairRequired) {
        if (repairControllerRotationMirror(
                store, recovery, workspace, workspace_capacity) !=
            ControllerRotationRecoveryStatus::Verified) {
            CryptoProvider::secureZero(&output, sizeof(output));
            CryptoProvider::secureZero(&recovery, sizeof(recovery));
            return OwnerRecoveryJournalStatus::StorageFailure;
        }
        recovery = recoverControllerRotation(
            store, workspace, workspace_capacity);
    }
    const bool exact_result =
        recovery.status == ControllerRotationRecoveryStatus::Verified &&
        controllerRotationRecordsEqual(recovery.record, output);
    if (!exact_result) CryptoProvider::secureZero(&output, sizeof(output));
    CryptoProvider::secureZero(&recovery, sizeof(recovery));
    return exact_result ? OwnerRecoveryJournalStatus::Verified
                        : OwnerRecoveryJournalStatus::ReadbackFailure;
}

namespace {

struct OwnerRecoveryRuntimeWorkingSet {
    OwnerRecoveryJournalResult journal;
    OwnerRecoveryRecord next;
    OwnerRecoveryRecord finalized;
    ControllerRotationRecord controller;
};

constexpr size_t kOwnerRuntimeJournalArenaBytes =
    kOwnerRecoveryWorkspaceBytes > kControllerRotationWorkspaceBytes
        ? kOwnerRecoveryWorkspaceBytes : kControllerRotationWorkspaceBytes;
constexpr size_t kOwnerRuntimeWorkingOffset =
    (kOwnerRuntimeJournalArenaBytes +
     alignof(OwnerRecoveryRuntimeWorkingSet) - 1U) &
    ~(alignof(OwnerRecoveryRuntimeWorkingSet) - 1U);

static_assert(
    kOwnerRuntimeWorkingOffset + sizeof(OwnerRecoveryRuntimeWorkingSet) <=
        kOwnerRecoveryRuntimeWorkspaceBytes,
    "owner recovery runtime workspace contract is too small");
static_assert(
    alignof(OwnerRecoveryRuntimeWorkingSet) <= alignof(OwnerRecoveryRecord),
    "owner recovery workspace base alignment is insufficient");

class OwnerRecoveryRuntimeWorkingGuard {
public:
    explicit OwnerRecoveryRuntimeWorkingGuard(
        OwnerRecoveryRuntimeWorkingSet &working
    ) : working_(working) {}
    ~OwnerRecoveryRuntimeWorkingGuard() {
        CryptoProvider::secureZero(&working_, sizeof(working_));
    }
    OwnerRecoveryRuntimeWorkingGuard(
        const OwnerRecoveryRuntimeWorkingGuard &) = delete;
    OwnerRecoveryRuntimeWorkingGuard &operator=(
        const OwnerRecoveryRuntimeWorkingGuard &) = delete;

private:
    OwnerRecoveryRuntimeWorkingSet &working_;
};

bool recoveryIdentityMatches(
    const OwnerRecoveryRecord &record,
    const PersistentState &state,
    const uint8_t recovery_spki_sha256[32]
) {
    return exact(record.board_id, state.provisioning.board_id.bytes,
                 sizeof(record.board_id)) &&
        exact(record.recovery_spki_sha256, recovery_spki_sha256,
              sizeof(record.recovery_spki_sha256));
}

bool repairOwnerRecoveryIfNeeded(
    OwnerRecoveryBlobStore &store,
    OwnerRecoveryJournalResult &journal,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (journal.status != OwnerRecoveryJournalStatus::RepairRequired) {
        return journal.status == OwnerRecoveryJournalStatus::Verified;
    }
    if (repairOwnerRecoveryMirror(
            store, journal, workspace, workspace_capacity) !=
        OwnerRecoveryJournalStatus::Verified) {
        return false;
    }
    journal = recoverOwnerRecoveryJournal(
        store, workspace, workspace_capacity);
    return journal.status == OwnerRecoveryJournalStatus::Verified;
}

} // namespace

OwnerRecoveryRuntimeResult reconcileOwnerRecoveryRuntime(
    OwnerRecoveryBlobStore &owner_store,
    ControllerRotationBlobStore &controller_store,
    AtomicPersistentStore &atomic_state_store,
    StateBlobStore &state_blob_store,
    PersistentState &state,
    const uint8_t recovery_spki_sha256[32],
    uint8_t *workspace,
    size_t workspace_capacity
) {
    OwnerRecoveryRuntimeResult result = {};
    result.status = OwnerRecoveryRuntimeStatus::InvalidArgument;
    if (workspace == nullptr || recovery_spki_sha256 == nullptr ||
        workspace_capacity < kOwnerRecoveryRuntimeWorkspaceBytes ||
        reinterpret_cast<uintptr_t>(workspace) %
                alignof(OwnerRecoveryRecord) != 0 ||
        !nonzero(state.provisioning.board_id.bytes,
                 sizeof(state.provisioning.board_id.bytes)) ||
        !nonzero(recovery_spki_sha256, 32)) {
        return result;
    }
    OwnerRecoveryRuntimeWorkingSet &working =
        *reinterpret_cast<OwnerRecoveryRuntimeWorkingSet *>(
            workspace + kOwnerRuntimeWorkingOffset);
    CryptoProvider::secureZero(&working, sizeof(working));
    OwnerRecoveryRuntimeWorkingGuard guard(working);
    working.journal = recoverOwnerRecoveryJournal(
        owner_store, workspace, workspace_capacity);
    if (working.journal.status == OwnerRecoveryJournalStatus::Absent) {
        if (initializeOwnerRecovery(
                state.provisioning.board_id.bytes, recovery_spki_sha256,
                working.next) != OwnerRecoveryStatus::Advanced ||
            initializeOwnerRecoveryMirrors(
                owner_store, working.next, workspace, workspace_capacity) !=
                OwnerRecoveryJournalStatus::Verified) {
            result.status = OwnerRecoveryRuntimeStatus::JournalFailure;
            return result;
        }
        result.status = OwnerRecoveryRuntimeStatus::Initialized;
        result.record = working.next;
        return result;
    }
    if (!repairOwnerRecoveryIfNeeded(
            owner_store, working.journal, workspace, workspace_capacity)) {
        result.status = OwnerRecoveryRuntimeStatus::JournalFailure;
        return result;
    }
    if (!recoveryIdentityMatches(
            working.journal.record, state, recovery_spki_sha256)) {
        result.status = OwnerRecoveryRuntimeStatus::IdentityMismatch;
        return result;
    }
    result.record = working.journal.record;
    if (working.journal.record.phase == OwnerRecoveryPhase::Closed ||
        working.journal.record.phase == OwnerRecoveryPhase::Locked ||
        working.journal.record.phase == OwnerRecoveryPhase::Finalized) {
        result.status = OwnerRecoveryRuntimeStatus::Ready;
        return result;
    }
    if (working.journal.record.phase == OwnerRecoveryPhase::WindowOpen) {
        if (closeInterruptedOwnerRecoveryWindow(
                working.journal.record, working.next) !=
                OwnerRecoveryStatus::Advanced ||
            commitOwnerRecoverySuccessor(
                owner_store, working.journal.record, working.next,
                workspace, workspace_capacity) !=
                OwnerRecoveryJournalStatus::Verified) {
            result.status = OwnerRecoveryRuntimeStatus::JournalFailure;
            return result;
        }
        working.journal = recoverOwnerRecoveryJournal(
            owner_store, workspace, workspace_capacity);
        if (!repairOwnerRecoveryIfNeeded(
                owner_store, working.journal, workspace,
                workspace_capacity)) {
            result.status = OwnerRecoveryRuntimeStatus::JournalFailure;
            return result;
        }
        result.status = OwnerRecoveryRuntimeStatus::InterruptedWindowClosed;
        result.record = working.journal.record;
        return result;
    }
    if (working.journal.record.phase != OwnerRecoveryPhase::Authorized) {
        result.status = OwnerRecoveryRuntimeStatus::JournalFailure;
        return result;
    }

    const bool state_already_committed = ownerRecoveredPersistentStateMatches(
        state, working.journal.record);
    if (!state_already_committed &&
        validateOwnerRecoveryStateTransition(
            state, working.journal.record) != OwnerRecoveryStatus::Advanced) {
        result.status = OwnerRecoveryRuntimeStatus::IdentityMismatch;
        return result;
    }
    if (applyOwnerRecoveryToControllerRotation(
            controller_store, working.journal.record, workspace,
            workspace_capacity, working.controller) !=
        OwnerRecoveryJournalStatus::Verified) {
        result.status = OwnerRecoveryRuntimeStatus::ControllerCommitFailure;
        return result;
    }
    if (!state_already_committed) {
        if (applyOwnerRecoveredPersistentStateInPlace(
                state, working.journal.record) !=
                OwnerRecoveryStatus::Advanced ||
            atomic_state_store.commit(state_blob_store, state) !=
                StateCodecStatus::Ok) {
            result.status = OwnerRecoveryRuntimeStatus::StateCommitFailure;
            return result;
        }
        result.status =
            OwnerRecoveryRuntimeStatus::AuthorityCommittedRestartRequired;
        return result;
    }

    if (finalizeOwnerRecovery(
            working.journal.record, working.finalized) !=
            OwnerRecoveryStatus::Advanced ||
        commitOwnerRecoverySuccessor(
            owner_store, working.journal.record, working.finalized,
            workspace, workspace_capacity) !=
            OwnerRecoveryJournalStatus::Verified) {
        result.status = OwnerRecoveryRuntimeStatus::JournalFailure;
        return result;
    }
    working.journal = recoverOwnerRecoveryJournal(
        owner_store, workspace, workspace_capacity);
    if (!repairOwnerRecoveryIfNeeded(
            owner_store, working.journal, workspace, workspace_capacity)) {
        result.status = OwnerRecoveryRuntimeStatus::JournalFailure;
        return result;
    }
    result.status = OwnerRecoveryRuntimeStatus::FinalizedRestartRequired;
    result.record = working.journal.record;
    return result;
}

} // namespace production
} // namespace rangelink
