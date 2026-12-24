#include "rangelink_production/controller_rotation.h"

#include <string.h>

#include "rangelink_production/persistent_state.h"
#include "protocol_contract.hpp"

namespace rangelink {
namespace production {
namespace {

bool nonzero(const uint8_t *value, size_t length) {
    if (value == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= value[index];
    return aggregate != 0;
}

constexpr uint8_t kRotationMagic[4] = {'C', 'R', 'L', '1'};
constexpr uint8_t kRotationDomainTerminator[] = {0};

void writeU16(uint8_t output[2], uint16_t value) {
    output[0] = static_cast<uint8_t>(value >> 8U);
    output[1] = static_cast<uint8_t>(value);
}

void writeU32(uint8_t output[4], uint32_t value) {
    for (size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<uint8_t>(value >> (24U - index * 8U));
    }
}

void writeU64(uint8_t output[8], uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
    }
}

uint16_t readU16(const uint8_t input[2]) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(input[0]) << 8U) | input[1]
    );
}

uint32_t readU32(const uint8_t input[4]) {
    uint32_t value = 0;
    for (size_t index = 0; index < 4; ++index) value = (value << 8U) | input[index];
    return value;
}

uint64_t readU64(const uint8_t input[8]) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) value = (value << 8U) | input[index];
    return value;
}

bool allzero(const void *value, size_t length) {
    return !nonzero(static_cast<const uint8_t *>(value), length);
}

bool exact(const void *left, const void *right, size_t length) {
    return CryptoProvider::constantTimeEqual(
        static_cast<const uint8_t *>(left),
        static_cast<const uint8_t *>(right),
        length
    );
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

bool credentialExact(
    const ControllerCredentialAuthority &left,
    const ControllerCredentialAuthority &right
) {
    return left.key_id == right.key_id && left.generation == right.generation &&
        exact(left.credential_id, right.credential_id, sizeof(left.credential_id)) &&
        exact(left.proof_key, right.proof_key, sizeof(left.proof_key));
}

bool authorityViewValid(const ControllerAuthorityStateView &view) {
    if (!view.paired) return true;
    return view.controller_epoch != 0 &&
        nonzero(view.board_id, sizeof(view.board_id)) &&
        credentialValid(view.active);
}

bool authorityViewMatches(
    const ControllerAuthorityStateView &view,
    const ControllerRotationRecord &record,
    const ControllerCredentialAuthority &authority
) {
    return view.paired && view.controller_epoch == record.controller_epoch &&
        exact(view.board_id, record.board_id, sizeof(view.board_id)) &&
        credentialExact(view.active, authority);
}

bool authorityViewExact(
    const ControllerAuthorityStateView &left,
    const ControllerAuthorityStateView &right
) {
    if (left.paired != right.paired) return false;
    if (!left.paired) return true;
    return left.controller_epoch == right.controller_epoch &&
        exact(left.board_id, right.board_id, sizeof(left.board_id)) &&
        credentialExact(left.active, right.active);
}

struct ControllerRotationRuntimeWorkingSet {
    ControllerAuthorityStateView view;
    ControllerAuthorityStateView candidate;
    ControllerAuthorityStateView readback;
    ControllerRotationRecovery recovery;
    ControllerRotationRecord current;
    ControllerRotationRecord finalized;
};

constexpr size_t kRuntimeWorkingAlignment =
    alignof(ControllerRotationRuntimeWorkingSet);
constexpr size_t kRuntimeWorkingOffset =
    (kControllerRotationWorkspaceBytes + kRuntimeWorkingAlignment - 1U) &
    ~(kRuntimeWorkingAlignment - 1U);

static_assert(
    (kRuntimeWorkingAlignment & (kRuntimeWorkingAlignment - 1U)) == 0,
    "controller rotation runtime alignment must be a power of two"
);
static_assert(
    kRuntimeWorkingAlignment <= alignof(ControllerRotationRecord),
    "controller rotation workspace base alignment is insufficient"
);

class ControllerRotationRuntimeWorkingSetGuard {
public:
    explicit ControllerRotationRuntimeWorkingSetGuard(
        ControllerRotationRuntimeWorkingSet &working
    ) : working_(working) {}
    ~ControllerRotationRuntimeWorkingSetGuard() {
        CryptoProvider::secureZero(&working_, sizeof(working_));
    }
    ControllerRotationRuntimeWorkingSetGuard(
        const ControllerRotationRuntimeWorkingSetGuard &) = delete;
    ControllerRotationRuntimeWorkingSetGuard &operator=(
        const ControllerRotationRuntimeWorkingSetGuard &) = delete;

private:
    ControllerRotationRuntimeWorkingSet &working_;
};

static_assert(
    kRuntimeWorkingOffset + sizeof(ControllerRotationRuntimeWorkingSet) <=
        kControllerRotationRuntimeWorkspaceBytes,
    "controller rotation runtime workspace contract is too small"
);

bool recordExact(
    const ControllerRotationRecord &left,
    const ControllerRotationRecord &right
) {
    return left.record_generation == right.record_generation &&
        left.controller_epoch == right.controller_epoch &&
        left.phase == right.phase &&
        exact(left.board_id, right.board_id, sizeof(left.board_id)) &&
        credentialExact(left.active, right.active) &&
        ((credentialZero(left.prepared) && credentialZero(right.prepared)) ||
         credentialExact(left.prepared, right.prepared)) &&
        ((credentialZero(left.retiring) && credentialZero(right.retiring)) ||
         credentialExact(left.retiring, right.retiring)) &&
        exact(left.rotation_id, right.rotation_id, sizeof(left.rotation_id)) &&
        exact(left.rotation_hash, right.rotation_hash, sizeof(left.rotation_hash)) &&
        exact(left.terminal_rotation_id, right.terminal_rotation_id,
              sizeof(left.terminal_rotation_id)) &&
        exact(left.terminal_rotation_hash, right.terminal_rotation_hash,
              sizeof(left.terminal_rotation_hash));
}

void writeCredential(
    uint8_t *output,
    size_t &offset,
    const ControllerCredentialAuthority &credential
) {
    memcpy(output + offset, credential.credential_id, 16); offset += 16;
    writeU32(output + offset, credential.key_id); offset += 4;
    writeU64(output + offset, credential.generation); offset += 8;
    memcpy(output + offset, credential.proof_key, 32); offset += 32;
}

void readCredential(
    const uint8_t *input,
    size_t &offset,
    ControllerCredentialAuthority &credential
) {
    memcpy(credential.credential_id, input + offset, 16); offset += 16;
    credential.key_id = readU32(input + offset); offset += 4;
    credential.generation = readU64(input + offset); offset += 8;
    memcpy(credential.proof_key, input + offset, 32); offset += 32;
}

bool encodedExact(
    const uint8_t *left,
    const uint8_t *right,
    size_t length
) {
    return CryptoProvider::constantTimeEqual(left, right, length);
}

bool transactionPresent(const ControllerRotationRecord &record) {
    return nonzero(record.rotation_id, sizeof(record.rotation_id)) &&
        nonzero(record.rotation_hash, sizeof(record.rotation_hash));
}

bool transactionAbsent(const ControllerRotationRecord &record) {
    return allzero(record.rotation_id, sizeof(record.rotation_id)) &&
        allzero(record.rotation_hash, sizeof(record.rotation_hash));
}

bool terminalExact(
    const ControllerRotationRecord &record,
    const ControllerRotationRequest &request
) {
    return exact(
               record.terminal_rotation_id,
               request.rotation_id,
               sizeof(record.terminal_rotation_id)
           ) &&
        exact(
               record.terminal_rotation_hash,
               request.rotation_hash,
               sizeof(record.terminal_rotation_hash)
           ) &&
        credentialExact(record.active, request.candidate);
}

bool bindingMatchesCredential(
    const ControllerRotationRecord &record,
    const ControllerCredentialAuthority &credential,
    const ControllerChallengeBinding &binding
) {
    return binding.key_id == credential.key_id &&
        binding.board_epoch == record.controller_epoch &&
        binding.credential_generation == credential.generation &&
        exact(binding.board_id, record.board_id, sizeof(record.board_id)) &&
        exact(
            binding.credential_id,
            credential.credential_id,
            sizeof(credential.credential_id)
        );
}

ControllerRotationStatus successor(
    const ControllerRotationRecord &current,
    ControllerRotationRecord &output
) {
    if (current.record_generation == UINT64_MAX) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return ControllerRotationStatus::GenerationExhausted;
    }
    output.record_generation = current.record_generation + 1U;
    return controllerRotationRecordValid(output)
        ? ControllerRotationStatus::Advanced
        : ControllerRotationStatus::InvalidRecord;
}

} // namespace

bool controllerRotationRecordValid(const ControllerRotationRecord &record) {
    if (record.record_generation == 0 || record.controller_epoch == 0 ||
        !nonzero(record.board_id, sizeof(record.board_id)) ||
        !credentialValid(record.active)) {
        return false;
    }
    const bool terminal_pair =
        nonzero(record.terminal_rotation_id, sizeof(record.terminal_rotation_id)) ==
        nonzero(record.terminal_rotation_hash, sizeof(record.terminal_rotation_hash));
    if (!terminal_pair) return false;
    switch (record.phase) {
        case ControllerRotationPhase::Stable:
            return credentialZero(record.prepared) &&
                credentialZero(record.retiring) && transactionAbsent(record) &&
                allzero(record.terminal_rotation_id,
                        sizeof(record.terminal_rotation_id));
        case ControllerRotationPhase::Prepared:
        case ControllerRotationPhase::NewProven:
            return credentialValid(record.prepared) &&
                credentialZero(record.retiring) && transactionPresent(record) &&
                record.prepared.generation == record.active.generation + 1U &&
                record.prepared.key_id > record.active.key_id &&
                !exact(record.prepared.credential_id,
                       record.active.credential_id,
                       sizeof(record.active.credential_id));
        case ControllerRotationPhase::Committed:
        case ControllerRotationPhase::PhysicalCommitted:
            return credentialZero(record.prepared) &&
                credentialValid(record.retiring) && transactionPresent(record) &&
                record.active.generation == record.retiring.generation + 1U &&
                record.active.key_id > record.retiring.key_id &&
                !credentialExact(record.active, record.retiring);
        case ControllerRotationPhase::Finalized:
            return credentialZero(record.prepared) &&
                credentialZero(record.retiring) && transactionAbsent(record) &&
                nonzero(record.terminal_rotation_id,
                        sizeof(record.terminal_rotation_id));
    }
    return false;
}

bool controllerRotationRecordsEqual(
    const ControllerRotationRecord &left,
    const ControllerRotationRecord &right
) {
    return controllerRotationRecordValid(left) &&
        controllerRotationRecordValid(right) && recordExact(left, right);
}

ControllerRotationStatus computeControllerRotationHash(
    const ControllerRotationRecord &current,
    const ControllerRotationRequest &request,
    uint8_t output[32]
) {
    if (output == nullptr) return ControllerRotationStatus::InvalidArgument;
    CryptoProvider::secureZero(output, 32);
    if (!controllerRotationRecordValid(current) ||
        !nonzero(request.rotation_id, sizeof(request.rotation_id)) ||
        !credentialValid(request.candidate)) {
        return ControllerRotationStatus::InvalidRecord;
    }
    uint8_t preimage[128] = {};
    uint8_t epoch[8] = {};
    uint8_t active_key[4] = {};
    uint8_t active_generation[8] = {};
    uint8_t candidate_key[4] = {};
    uint8_t candidate_generation[8] = {};
    writeU64(epoch, current.controller_epoch);
    writeU32(active_key, current.active.key_id);
    writeU64(active_generation, current.active.generation);
    writeU32(candidate_key, request.candidate.key_id);
    writeU64(candidate_generation, request.candidate.generation);
    size_t offset = 0;
#define RL_ROTATION_HASH_APPEND(value, length) \
    do { memcpy(preimage + offset, value, length); offset += length; } while (false)
    RL_ROTATION_HASH_APPEND(current.board_id, sizeof(current.board_id));
    RL_ROTATION_HASH_APPEND(epoch, sizeof(epoch));
    RL_ROTATION_HASH_APPEND(request.rotation_id, sizeof(request.rotation_id));
    RL_ROTATION_HASH_APPEND(current.active.credential_id,
                            sizeof(current.active.credential_id));
    RL_ROTATION_HASH_APPEND(active_key, sizeof(active_key));
    RL_ROTATION_HASH_APPEND(active_generation, sizeof(active_generation));
    RL_ROTATION_HASH_APPEND(request.candidate.credential_id,
                            sizeof(request.candidate.credential_id));
    RL_ROTATION_HASH_APPEND(candidate_key, sizeof(candidate_key));
    RL_ROTATION_HASH_APPEND(candidate_generation, sizeof(candidate_generation));
    RL_ROTATION_HASH_APPEND(request.candidate.proof_key,
                            sizeof(request.candidate.proof_key));
#undef RL_ROTATION_HASH_APPEND
    const ByteSpan parts[] = {
        {reinterpret_cast<const uint8_t *>(
             rangelink::protocol::kLanControllerRotationHashDomain),
         sizeof(rangelink::protocol::kLanControllerRotationHashDomain) - 1},
        {kRotationDomainTerminator, sizeof(kRotationDomainTerminator)},
        {preimage, sizeof(preimage)},
    };
    const bool exact_length = offset == sizeof(preimage);
    const CryptoStatus status = exact_length
        ? CryptoProvider::sha256(parts, sizeof(parts) / sizeof(parts[0]), output)
        : CryptoStatus::HashFailure;
    CryptoProvider::secureZero(preimage, sizeof(preimage));
    CryptoProvider::secureZero(epoch, sizeof(epoch));
    CryptoProvider::secureZero(active_key, sizeof(active_key));
    CryptoProvider::secureZero(active_generation, sizeof(active_generation));
    CryptoProvider::secureZero(candidate_key, sizeof(candidate_key));
    CryptoProvider::secureZero(candidate_generation, sizeof(candidate_generation));
    return status == CryptoStatus::Ok ? ControllerRotationStatus::Advanced
                                      : ControllerRotationStatus::InvalidRecord;
}

ControllerRotationStatus buildControllerRotationRequest(
    const ControllerRotationRecord &current,
    const uint8_t rotation_id[16],
    const uint8_t candidate_credential_id[16],
    uint32_t candidate_key_id,
    uint64_t candidate_generation,
    ControllerRotationRequest &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (rotation_id == nullptr || candidate_credential_id == nullptr) {
        return ControllerRotationStatus::InvalidArgument;
    }
    if (!controllerRotationRecordValid(current) ||
        current.active.generation == UINT64_MAX ||
        candidate_generation != current.active.generation + 1U ||
        candidate_key_id <= current.active.key_id ||
        !nonzero(rotation_id, 16) ||
        !nonzero(candidate_credential_id, 16) ||
        exact(candidate_credential_id, current.active.credential_id, 16)) {
        return ControllerRotationStatus::InvalidRecord;
    }
    memcpy(output.rotation_id, rotation_id, sizeof(output.rotation_id));
    memcpy(output.candidate.credential_id, candidate_credential_id,
           sizeof(output.candidate.credential_id));
    output.candidate.key_id = candidate_key_id;
    output.candidate.generation = candidate_generation;
    if (deriveRotatedControllerProofKey(
            current.active.proof_key, current.board_id, rotation_id,
            candidate_credential_id, candidate_key_id,
            candidate_generation, output.candidate.proof_key) !=
            ControllerChallengeStatus::Ok ||
        computeControllerRotationHash(
            current, output, output.rotation_hash) !=
            ControllerRotationStatus::Advanced) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return ControllerRotationStatus::InvalidRecord;
    }
    return ControllerRotationStatus::Advanced;
}

bool controllerRotationSuccessorValid(
    const ControllerRotationRecord &previous,
    const ControllerRotationRecord &candidate
) {
    if (!controllerRotationRecordValid(previous) ||
        !controllerRotationRecordValid(candidate) ||
        previous.record_generation == UINT64_MAX ||
        candidate.record_generation != previous.record_generation + 1U ||
        !exact(previous.board_id, candidate.board_id, sizeof(previous.board_id))) {
        return false;
    }
    // A factory-bound owner recovery is represented as a terminal authority
    // replacement. The owner-recovery coordinator is the sole constructor of
    // this transition; the journal must nevertheless understand it so that an
    // adjacent old/new pair remains recoverable after any power cut.
    if ((previous.phase == ControllerRotationPhase::Stable ||
         previous.phase == ControllerRotationPhase::Finalized) &&
        candidate.phase == ControllerRotationPhase::Finalized &&
        previous.controller_epoch != UINT64_MAX &&
        candidate.controller_epoch == previous.controller_epoch + 1U) {
        return credentialZero(candidate.prepared) &&
            credentialZero(candidate.retiring) &&
            transactionAbsent(candidate) &&
            candidate.active.generation == previous.active.generation + 1U &&
            candidate.active.key_id > previous.active.key_id &&
            !credentialExact(candidate.active, previous.active) &&
            nonzero(candidate.terminal_rotation_id,
                    sizeof(candidate.terminal_rotation_id)) &&
            nonzero(candidate.terminal_rotation_hash,
                    sizeof(candidate.terminal_rotation_hash));
    }
    if (previous.controller_epoch != candidate.controller_epoch) return false;
    if ((previous.phase == ControllerRotationPhase::Stable ||
         previous.phase == ControllerRotationPhase::Finalized) &&
        candidate.phase == ControllerRotationPhase::PhysicalCommitted) {
        ControllerRotationRequest request = {};
        request.candidate = candidate.active;
        memcpy(request.rotation_id, candidate.rotation_id, sizeof(request.rotation_id));
        uint8_t expected_hash[32] = {};
        const bool valid = credentialExact(previous.active, candidate.retiring) &&
            exact(previous.terminal_rotation_id, candidate.terminal_rotation_id, 16) &&
            exact(previous.terminal_rotation_hash, candidate.terminal_rotation_hash, 32) &&
            computeControllerRotationHash(previous, request, expected_hash) ==
                ControllerRotationStatus::Advanced &&
            exact(expected_hash, candidate.rotation_hash, 32);
        CryptoProvider::secureZero(&request, sizeof(request));
        CryptoProvider::secureZero(expected_hash, sizeof(expected_hash));
        return valid;
    }
    if ((previous.phase == ControllerRotationPhase::Stable ||
         previous.phase == ControllerRotationPhase::Finalized) &&
        candidate.phase == ControllerRotationPhase::Prepared) {
        return credentialExact(previous.active, candidate.active) &&
            credentialZero(candidate.retiring) &&
            candidate.prepared.generation == previous.active.generation + 1U &&
            candidate.prepared.key_id > previous.active.key_id &&
            !exact(candidate.prepared.credential_id,
                   previous.active.credential_id,
                   sizeof(previous.active.credential_id)) &&
            exact(previous.terminal_rotation_id,
                  candidate.terminal_rotation_id,
                  sizeof(previous.terminal_rotation_id)) &&
            exact(previous.terminal_rotation_hash,
                  candidate.terminal_rotation_hash,
                  sizeof(previous.terminal_rotation_hash));
    }
    if (previous.phase == ControllerRotationPhase::Prepared &&
        candidate.phase == ControllerRotationPhase::NewProven) {
        ControllerRotationRecord expected = previous;
        expected.record_generation += 1U;
        expected.phase = ControllerRotationPhase::NewProven;
        return recordExact(expected, candidate);
    }
    if (previous.phase == ControllerRotationPhase::NewProven &&
        candidate.phase == ControllerRotationPhase::Committed) {
        ControllerRotationRecord expected = previous;
        expected.record_generation += 1U;
        expected.phase = ControllerRotationPhase::Committed;
        expected.retiring = previous.active;
        expected.active = previous.prepared;
        CryptoProvider::secureZero(&expected.prepared, sizeof(expected.prepared));
        const bool match = recordExact(expected, candidate);
        CryptoProvider::secureZero(&expected, sizeof(expected));
        return match;
    }
    if ((previous.phase == ControllerRotationPhase::Committed ||
         previous.phase == ControllerRotationPhase::PhysicalCommitted) &&
        candidate.phase == ControllerRotationPhase::Finalized) {
        ControllerRotationRecord expected = previous;
        expected.record_generation += 1U;
        expected.phase = ControllerRotationPhase::Finalized;
        CryptoProvider::secureZero(&expected.retiring, sizeof(expected.retiring));
        memcpy(expected.terminal_rotation_id,
               previous.rotation_id, sizeof(expected.terminal_rotation_id));
        memcpy(expected.terminal_rotation_hash,
               previous.rotation_hash, sizeof(expected.terminal_rotation_hash));
        CryptoProvider::secureZero(expected.rotation_id, sizeof(expected.rotation_id));
        CryptoProvider::secureZero(expected.rotation_hash, sizeof(expected.rotation_hash));
        const bool match = recordExact(expected, candidate);
        CryptoProvider::secureZero(&expected, sizeof(expected));
        return match;
    }
    return false;
}

ControllerRotationRecoveryStatus encodeControllerRotationRecord(
    const ControllerRotationRecord &record,
    uint8_t *output,
    size_t capacity
) {
    if (output == nullptr) return ControllerRotationRecoveryStatus::InvalidArgument;
    if (capacity < kControllerRotationRecordBytes) {
        return ControllerRotationRecoveryStatus::InvalidArgument;
    }
    if (!controllerRotationRecordValid(record)) {
        return ControllerRotationRecoveryStatus::InvalidRecord;
    }
    size_t offset = 0;
    memcpy(output + offset, kRotationMagic, sizeof(kRotationMagic));
    offset += sizeof(kRotationMagic);
    writeU16(output + offset, kControllerRotationSchemaVersion); offset += 2;
    writeU16(output + offset,
             static_cast<uint16_t>(kControllerRotationRecordBytes)); offset += 2;
    writeU64(output + offset, record.record_generation); offset += 8;
    memcpy(output + offset, record.board_id, sizeof(record.board_id));
    offset += sizeof(record.board_id);
    writeU64(output + offset, record.controller_epoch); offset += 8;
    output[offset++] = static_cast<uint8_t>(record.phase);
    writeCredential(output, offset, record.active);
    writeCredential(output, offset, record.prepared);
    writeCredential(output, offset, record.retiring);
    memcpy(output + offset, record.rotation_id, sizeof(record.rotation_id));
    offset += sizeof(record.rotation_id);
    memcpy(output + offset, record.rotation_hash, sizeof(record.rotation_hash));
    offset += sizeof(record.rotation_hash);
    memcpy(output + offset, record.terminal_rotation_id,
           sizeof(record.terminal_rotation_id));
    offset += sizeof(record.terminal_rotation_id);
    memcpy(output + offset, record.terminal_rotation_hash,
           sizeof(record.terminal_rotation_hash));
    offset += sizeof(record.terminal_rotation_hash);
    if (offset != kControllerRotationRecordBytes - sizeof(uint32_t)) {
        CryptoProvider::secureZero(output, kControllerRotationRecordBytes);
        return ControllerRotationRecoveryStatus::InvalidRecord;
    }
    writeU32(output + offset, crc32(output, offset));
    return ControllerRotationRecoveryStatus::Verified;
}

ControllerRotationRecoveryStatus decodeControllerRotationRecord(
    const uint8_t *input,
    size_t length,
    ControllerRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (input == nullptr) return ControllerRotationRecoveryStatus::InvalidArgument;
    if (length != kControllerRotationRecordBytes ||
        memcmp(input, kRotationMagic, sizeof(kRotationMagic)) != 0) {
        return ControllerRotationRecoveryStatus::InvalidRecord;
    }
    if (readU16(input + 4) != kControllerRotationSchemaVersion) {
        return ControllerRotationRecoveryStatus::FutureSchema;
    }
    if (readU16(input + 6) != kControllerRotationRecordBytes ||
        readU32(input + length - sizeof(uint32_t)) !=
            crc32(input, length - sizeof(uint32_t))) {
        return ControllerRotationRecoveryStatus::InvalidRecord;
    }
    size_t offset = 8;
    output.record_generation = readU64(input + offset); offset += 8;
    memcpy(output.board_id, input + offset, sizeof(output.board_id));
    offset += sizeof(output.board_id);
    output.controller_epoch = readU64(input + offset); offset += 8;
    output.phase = static_cast<ControllerRotationPhase>(input[offset++]);
    readCredential(input, offset, output.active);
    readCredential(input, offset, output.prepared);
    readCredential(input, offset, output.retiring);
    memcpy(output.rotation_id, input + offset, sizeof(output.rotation_id));
    offset += sizeof(output.rotation_id);
    memcpy(output.rotation_hash, input + offset, sizeof(output.rotation_hash));
    offset += sizeof(output.rotation_hash);
    memcpy(output.terminal_rotation_id, input + offset,
           sizeof(output.terminal_rotation_id));
    offset += sizeof(output.terminal_rotation_id);
    memcpy(output.terminal_rotation_hash, input + offset,
           sizeof(output.terminal_rotation_hash));
    offset += sizeof(output.terminal_rotation_hash);
    if (offset != length - sizeof(uint32_t) ||
        !controllerRotationRecordValid(output)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return ControllerRotationRecoveryStatus::InvalidRecord;
    }
    uint8_t canonical[kControllerRotationRecordBytes] = {};
    const ControllerRotationRecoveryStatus encoded =
        encodeControllerRotationRecord(output, canonical, sizeof(canonical));
    const bool canonical_match = encoded == ControllerRotationRecoveryStatus::Verified &&
        encodedExact(canonical, input, sizeof(canonical));
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (!canonical_match) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return ControllerRotationRecoveryStatus::InvalidRecord;
    }
    return ControllerRotationRecoveryStatus::Verified;
}

namespace {

ControllerRotationRecovery recoveryResult(
    ControllerRotationRecoveryStatus status
) {
    ControllerRotationRecovery value = {};
    value.status = status;
    value.active_slot = 0xFF;
    value.repair_slot = 0xFF;
    return value;
}

ControllerRotationRecovery scrubAndReturn(
    ControllerRotationRecovery value,
    uint8_t *workspace,
    size_t capacity,
    ControllerRotationRecord &first,
    ControllerRotationRecord &second
) {
    CryptoProvider::secureZero(&first, sizeof(first));
    CryptoProvider::secureZero(&second, sizeof(second));
    if (workspace != nullptr && capacity >= kControllerRotationWorkspaceBytes) {
        CryptoProvider::secureZero(workspace, kControllerRotationWorkspaceBytes);
    }
    return value;
}

} // namespace

ControllerRotationRecovery recoverControllerRotation(
    ControllerRotationBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ControllerRotationRecovery result = recoveryResult(
        ControllerRotationRecoveryStatus::InvalidArgument
    );
    if (workspace == nullptr ||
        workspace_capacity < kControllerRotationWorkspaceBytes ||
        reinterpret_cast<uintptr_t>(workspace) %
                alignof(ControllerRotationRecord) != 0) {
        return result;
    }
    ControllerRotationRecord &first_record = result.record;
    ControllerRotationRecord &second_record =
        *reinterpret_cast<ControllerRotationRecord *>(
            workspace + kControllerRotationScratchRecordOffset);
    CryptoProvider::secureZero(&second_record, sizeof(second_record));
    uint8_t *first = workspace;
    uint8_t *second = workspace + kControllerRotationRecordBytes;
    uint8_t *reread = second + kControllerRotationRecordBytes;
    size_t lengths[2] = {};
    const ControllerRotationStorageStatus reads[2] = {
        store.readControllerRotationSlot(
            0, first, kControllerRotationRecordBytes, lengths[0]),
        store.readControllerRotationSlot(
            1, second, kControllerRotationRecordBytes, lengths[1]),
    };
    if (reads[0] == ControllerRotationStorageStatus::IoFailure ||
        reads[1] == ControllerRotationStorageStatus::IoFailure) {
        result.status = ControllerRotationRecoveryStatus::StorageFailure;
        return scrubAndReturn(result, workspace, workspace_capacity,
                              first_record, second_record);
    }
    const bool empty[2] = {
        reads[0] == ControllerRotationStorageStatus::Empty,
        reads[1] == ControllerRotationStorageStatus::Empty,
    };
    if (empty[0] && empty[1]) {
        result.status = ControllerRotationRecoveryStatus::Absent;
        return scrubAndReturn(result, workspace, workspace_capacity,
                              first_record, second_record);
    }
    const ControllerRotationRecoveryStatus decoded[2] = {
        empty[0] ? ControllerRotationRecoveryStatus::Absent
                 : decodeControllerRotationRecord(
                       first, lengths[0], first_record),
        empty[1] ? ControllerRotationRecoveryStatus::Absent
                 : decodeControllerRotationRecord(
                       second, lengths[1], second_record),
    };
    if (decoded[0] == ControllerRotationRecoveryStatus::FutureSchema ||
        decoded[1] == ControllerRotationRecoveryStatus::FutureSchema) {
        result.status = ControllerRotationRecoveryStatus::FutureSchema;
        return scrubAndReturn(result, workspace, workspace_capacity,
                              first_record, second_record);
    }
    const bool valid[2] = {
        decoded[0] == ControllerRotationRecoveryStatus::Verified,
        decoded[1] == ControllerRotationRecoveryStatus::Verified,
    };
    uint8_t selected = 0xFF;
    bool repair = false;
    if (valid[0] && valid[1]) {
        if (first_record.record_generation == second_record.record_generation) {
            if (!encodedExact(first, second, kControllerRotationRecordBytes)) {
                result.status = ControllerRotationRecoveryStatus::DivergentGeneration;
                return scrubAndReturn(result, workspace, workspace_capacity,
                                      first_record, second_record);
            }
            selected = 0;
        } else {
            const uint8_t newer = first_record.record_generation >
                    second_record.record_generation ? 0 : 1;
            const uint8_t older = newer == 0 ? 1 : 0;
            const ControllerRotationRecord &newer_record = newer == 0
                ? first_record : second_record;
            const ControllerRotationRecord &older_record = older == 0
                ? first_record : second_record;
            if (older_record.record_generation == UINT64_MAX ||
                newer_record.record_generation !=
                    older_record.record_generation + 1U ||
                !controllerRotationSuccessorValid(older_record, newer_record)) {
                result.status = ControllerRotationRecoveryStatus::GenerationGap;
                return scrubAndReturn(result, workspace, workspace_capacity,
                                      first_record, second_record);
            }
            selected = newer;
            repair = true;
        }
    } else if (valid[0] || valid[1]) {
        selected = valid[0] ? 0 : 1;
        repair = true;
    } else {
        result.status = ControllerRotationRecoveryStatus::InvalidRecord;
        return scrubAndReturn(result, workspace, workspace_capacity,
                              first_record, second_record);
    }

    const uint8_t *selected_image = selected == 0 ? first : second;
    size_t reread_length = 0;
    if (store.readControllerRotationSlot(
            selected, reread, kControllerRotationRecordBytes, reread_length) !=
            ControllerRotationStorageStatus::Ok ||
        reread_length != kControllerRotationRecordBytes ||
        !encodedExact(selected_image, reread, kControllerRotationRecordBytes)) {
        result.status = ControllerRotationRecoveryStatus::SelectedSlotChanged;
        return scrubAndReturn(result, workspace, workspace_capacity,
                              first_record, second_record);
    }
    result.status = repair ? ControllerRotationRecoveryStatus::RepairRequired
                           : ControllerRotationRecoveryStatus::Verified;
    result.active_slot = selected;
    result.repair_slot = repair ? static_cast<uint8_t>(selected == 0 ? 1 : 0)
                                : 0xFF;
    if (selected != 0) result.record = second_record;
    return scrubAndReturn(result, workspace, workspace_capacity,
                          first_record, second_record);
}

namespace {

ControllerRotationRecoveryStatus writeAndVerify(
    ControllerRotationBlobStore &store,
    uint8_t slot,
    const uint8_t *image,
    uint8_t *readback
) {
    if (store.writeControllerRotationSlot(
            slot, image, kControllerRotationRecordBytes) !=
        ControllerRotationStorageStatus::Ok) {
        return ControllerRotationRecoveryStatus::StorageFailure;
    }
    size_t length = 0;
    if (store.readControllerRotationSlot(
            slot, readback, kControllerRotationRecordBytes, length) !=
            ControllerRotationStorageStatus::Ok ||
        length != kControllerRotationRecordBytes ||
        !encodedExact(image, readback, kControllerRotationRecordBytes)) {
        return ControllerRotationRecoveryStatus::ReadbackFailure;
    }
    ControllerRotationRecord decoded = {};
    const ControllerRotationRecoveryStatus status =
        decodeControllerRotationRecord(readback, length, decoded);
    CryptoProvider::secureZero(&decoded, sizeof(decoded));
    return status;
}

} // namespace

ControllerRotationRecoveryStatus initializeControllerRotationMirrors(
    ControllerRotationBlobStore &store,
    const ControllerRotationRecord &genesis,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kControllerRotationWorkspaceBytes ||
        genesis.record_generation != 1 ||
        genesis.phase != ControllerRotationPhase::Stable) {
        return ControllerRotationRecoveryStatus::InvalidArgument;
    }
    const ControllerRotationRecovery existing = recoverControllerRotation(
        store, workspace, workspace_capacity
    );
    if (existing.status != ControllerRotationRecoveryStatus::Absent) {
        return ControllerRotationRecoveryStatus::TransitionRejected;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kControllerRotationRecordBytes;
    ControllerRotationRecoveryStatus status = encodeControllerRotationRecord(
        genesis, image, kControllerRotationRecordBytes
    );
    if (status == ControllerRotationRecoveryStatus::Verified) {
        status = writeAndVerify(store, 0, image, readback);
    }
    if (status == ControllerRotationRecoveryStatus::Verified) {
        status = writeAndVerify(store, 1, image, readback);
    }
    CryptoProvider::secureZero(workspace, kControllerRotationWorkspaceBytes);
    return status;
}

ControllerRotationRecoveryStatus repairControllerRotationMirror(
    ControllerRotationBlobStore &store,
    const ControllerRotationRecovery &recovery,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kControllerRotationWorkspaceBytes ||
        recovery.status != ControllerRotationRecoveryStatus::RepairRequired ||
        recovery.active_slot > 1 || recovery.repair_slot > 1 ||
        recovery.active_slot == recovery.repair_slot ||
        !controllerRotationRecordValid(recovery.record)) {
        return ControllerRotationRecoveryStatus::InvalidArgument;
    }
    const ControllerRotationRecovery fresh = recoverControllerRotation(
        store, workspace, workspace_capacity
    );
    if (fresh.status != ControllerRotationRecoveryStatus::RepairRequired ||
        fresh.active_slot != recovery.active_slot ||
        fresh.repair_slot != recovery.repair_slot ||
        !recordExact(fresh.record, recovery.record)) {
        return ControllerRotationRecoveryStatus::SelectedSlotChanged;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kControllerRotationRecordBytes;
    ControllerRotationRecoveryStatus status = encodeControllerRotationRecord(
        fresh.record, image, kControllerRotationRecordBytes
    );
    if (status == ControllerRotationRecoveryStatus::Verified) {
        status = writeAndVerify(store, fresh.repair_slot, image, readback);
    }
    CryptoProvider::secureZero(workspace, kControllerRotationWorkspaceBytes);
    if (status != ControllerRotationRecoveryStatus::Verified) return status;
    const ControllerRotationRecovery repaired = recoverControllerRotation(
        store, workspace, workspace_capacity
    );
    return repaired.status == ControllerRotationRecoveryStatus::Verified &&
        recordExact(repaired.record, recovery.record)
        ? ControllerRotationRecoveryStatus::Verified
        : ControllerRotationRecoveryStatus::ReadbackFailure;
}

ControllerRotationRecoveryStatus commitControllerRotationSuccessor(
    ControllerRotationBlobStore &store,
    const ControllerRotationRecord &expected_current,
    const ControllerRotationRecord &candidate,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kControllerRotationWorkspaceBytes ||
        !controllerRotationSuccessorValid(expected_current, candidate)) {
        return ControllerRotationRecoveryStatus::TransitionRejected;
    }
    ControllerRotationRecovery current = recoverControllerRotation(
        store, workspace, workspace_capacity
    );
    if (current.status == ControllerRotationRecoveryStatus::RepairRequired) {
        const ControllerRotationRecoveryStatus repaired =
            repairControllerRotationMirror(
                store, current, workspace, workspace_capacity
            );
        if (repaired != ControllerRotationRecoveryStatus::Verified) return repaired;
        current = recoverControllerRotation(store, workspace, workspace_capacity);
    }
    if (current.status != ControllerRotationRecoveryStatus::Verified ||
        !recordExact(current.record, expected_current)) {
        return ControllerRotationRecoveryStatus::SelectedSlotChanged;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kControllerRotationRecordBytes;
    ControllerRotationRecoveryStatus status = encodeControllerRotationRecord(
        candidate, image, kControllerRotationRecordBytes
    );
    const uint8_t target = current.active_slot == 0 ? 1 : 0;
    if (status == ControllerRotationRecoveryStatus::Verified) {
        status = writeAndVerify(store, target, image, readback);
    }
    CryptoProvider::secureZero(workspace, kControllerRotationWorkspaceBytes);
    if (status != ControllerRotationRecoveryStatus::Verified) return status;
    current = recoverControllerRotation(store, workspace, workspace_capacity);
    return current.status == ControllerRotationRecoveryStatus::RepairRequired &&
        recordExact(current.record, candidate)
        ? ControllerRotationRecoveryStatus::Verified
        : ControllerRotationRecoveryStatus::ReadbackFailure;
}

ControllerRotationStatus initializeControllerRotation(
    const uint8_t board_id[16],
    uint64_t controller_epoch,
    const ControllerCredentialAuthority &active,
    ControllerRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (board_id == nullptr) return ControllerRotationStatus::InvalidArgument;
    output.record_generation = 1;
    memcpy(output.board_id, board_id, sizeof(output.board_id));
    output.controller_epoch = controller_epoch;
    output.phase = ControllerRotationPhase::Stable;
    output.active = active;
    if (!controllerRotationRecordValid(output)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return ControllerRotationStatus::InvalidRecord;
    }
    return ControllerRotationStatus::Advanced;
}

ControllerRotationStatus prepareControllerRotation(
    const ControllerRotationRecord &current,
    const ControllerChallengeBinding &active_binding,
    const uint8_t active_proof[32],
    const ControllerRotationRequest &request,
    ControllerRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (active_proof == nullptr) return ControllerRotationStatus::InvalidArgument;
    if (!controllerRotationRecordValid(current)) {
        return ControllerRotationStatus::InvalidRecord;
    }
    if (!bindingMatchesCredential(current, current.active, active_binding) ||
        verifyControllerChallengeProof(
            current.active.proof_key, active_binding, active_proof
        ) != ControllerChallengeStatus::Ok) {
        return ControllerRotationStatus::AuthenticationFailure;
    }
    if (current.phase == ControllerRotationPhase::Finalized &&
        terminalExact(current, request)) {
        output = current;
        return ControllerRotationStatus::Idempotent;
    }
    uint8_t expected_rotation_hash[32] = {};
    const ControllerRotationStatus hash_status = computeControllerRotationHash(
        current, request, expected_rotation_hash
    );
    const bool hash_matches = hash_status == ControllerRotationStatus::Advanced &&
        exact(expected_rotation_hash, request.rotation_hash,
              sizeof(expected_rotation_hash));
    CryptoProvider::secureZero(
        expected_rotation_hash, sizeof(expected_rotation_hash)
    );
    if (!hash_matches) return ControllerRotationStatus::TransactionConflict;
    if (current.phase == ControllerRotationPhase::Prepared ||
        current.phase == ControllerRotationPhase::NewProven) {
        if (transactionPresent(current) &&
            exact(current.rotation_id, request.rotation_id, 16) &&
            exact(current.rotation_hash, request.rotation_hash, 32) &&
            credentialExact(current.prepared, request.candidate)) {
            output = current;
            return ControllerRotationStatus::Idempotent;
        }
        return ControllerRotationStatus::TransactionConflict;
    }
    if (current.phase != ControllerRotationPhase::Stable &&
        current.phase != ControllerRotationPhase::Finalized) {
        return ControllerRotationStatus::InvalidState;
    }
    if (!nonzero(request.rotation_id, sizeof(request.rotation_id)) ||
        !nonzero(request.rotation_hash, sizeof(request.rotation_hash)) ||
        !credentialValid(request.candidate) ||
        current.active.generation == UINT64_MAX ||
        request.candidate.generation != current.active.generation + 1U ||
        request.candidate.key_id <= current.active.key_id ||
        exact(request.candidate.credential_id,
              current.active.credential_id,
              sizeof(current.active.credential_id))) {
        return ControllerRotationStatus::AuthenticationFailure;
    }
    output = current;
    output.phase = ControllerRotationPhase::Prepared;
    output.prepared = request.candidate;
    memcpy(output.rotation_id, request.rotation_id, sizeof(output.rotation_id));
    memcpy(output.rotation_hash, request.rotation_hash, sizeof(output.rotation_hash));
    return successor(current, output);
}

ControllerRotationStatus provePreparedController(
    const ControllerRotationRecord &current,
    const ControllerChallengeBinding &prepared_binding,
    const uint8_t prepared_proof[32],
    ControllerRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (prepared_proof == nullptr) return ControllerRotationStatus::InvalidArgument;
    if (!controllerRotationRecordValid(current)) {
        return ControllerRotationStatus::InvalidRecord;
    }
    if ((current.phase == ControllerRotationPhase::Prepared ||
         current.phase == ControllerRotationPhase::NewProven) &&
        (!bindingMatchesCredential(
             current, current.prepared, prepared_binding) ||
         verifyControllerChallengeProof(
             current.prepared.proof_key, prepared_binding, prepared_proof
         ) != ControllerChallengeStatus::Ok)) {
        return ControllerRotationStatus::AuthenticationFailure;
    }
    if (current.phase == ControllerRotationPhase::NewProven) {
        output = current;
        return ControllerRotationStatus::Idempotent;
    }
    if (current.phase != ControllerRotationPhase::Prepared) {
        return ControllerRotationStatus::InvalidState;
    }
    output = current;
    output.phase = ControllerRotationPhase::NewProven;
    return successor(current, output);
}

ControllerRotationStatus commitControllerRotation(
    const ControllerRotationRecord &current,
    ControllerRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!controllerRotationRecordValid(current)) {
        return ControllerRotationStatus::InvalidRecord;
    }
    if (current.phase == ControllerRotationPhase::Committed) {
        output = current;
        return ControllerRotationStatus::Idempotent;
    }
    if (current.phase != ControllerRotationPhase::NewProven) {
        return ControllerRotationStatus::InvalidState;
    }
    output = current;
    output.phase = ControllerRotationPhase::Committed;
    output.retiring = current.active;
    output.active = current.prepared;
    CryptoProvider::secureZero(&output.prepared, sizeof(output.prepared));
    return successor(current, output);
}

ControllerRotationStatus commitPhysicalControllerReplacement(
    const ControllerRotationRecord &current,
    const ControllerRotationRequest &request,
    ControllerRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!controllerRotationRecordValid(current) ||
        (current.phase != ControllerRotationPhase::Stable &&
         current.phase != ControllerRotationPhase::Finalized)) {
        return ControllerRotationStatus::InvalidState;
    }
    uint8_t expected_hash[32] = {};
    const bool valid = current.active.generation != UINT64_MAX &&
        request.candidate.generation == current.active.generation + 1U &&
        request.candidate.key_id > current.active.key_id &&
        !exact(request.candidate.credential_id, current.active.credential_id, 16) &&
        computeControllerRotationHash(current, request, expected_hash) ==
            ControllerRotationStatus::Advanced &&
        exact(expected_hash, request.rotation_hash, 32);
    CryptoProvider::secureZero(expected_hash, sizeof(expected_hash));
    if (!valid) return ControllerRotationStatus::InvalidArgument;
    output = current;
    output.phase = ControllerRotationPhase::PhysicalCommitted;
    output.retiring = current.active;
    output.active = request.candidate;
    memcpy(output.rotation_id, request.rotation_id, sizeof(output.rotation_id));
    memcpy(output.rotation_hash, request.rotation_hash, sizeof(output.rotation_hash));
    return successor(current, output);
}

ControllerRotationStatus finalizeControllerRotation(
    const ControllerRotationRecord &current,
    ControllerRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!controllerRotationRecordValid(current)) {
        return ControllerRotationStatus::InvalidRecord;
    }
    if (current.phase == ControllerRotationPhase::Finalized) {
        output = current;
        return ControllerRotationStatus::Idempotent;
    }
    if (current.phase != ControllerRotationPhase::Committed &&
        current.phase != ControllerRotationPhase::PhysicalCommitted) {
        return ControllerRotationStatus::InvalidState;
    }
    output = current;
    output.phase = ControllerRotationPhase::Finalized;
    CryptoProvider::secureZero(&output.retiring, sizeof(output.retiring));
    memcpy(
        output.terminal_rotation_id,
        current.rotation_id,
        sizeof(output.terminal_rotation_id)
    );
    memcpy(
        output.terminal_rotation_hash,
        current.rotation_hash,
        sizeof(output.terminal_rotation_hash)
    );
    CryptoProvider::secureZero(output.rotation_id, sizeof(output.rotation_id));
    CryptoProvider::secureZero(output.rotation_hash, sizeof(output.rotation_hash));
    return successor(current, output);
}

bool controllerCredentialMayAuthenticate(
    const ControllerRotationRecord &record,
    const ControllerCredentialAuthority &presented
) {
    return controllerRotationRecordValid(record) &&
        credentialExact(record.active, presented);
}

ControllerRotationRuntimeStatus reconcileControllerRotationRuntimeInto(
    ControllerRotationBlobStore &journal,
    ControllerAuthorityStateStore &authority_state,
    uint8_t *workspace,
    size_t workspace_capacity,
    ControllerRotationRuntimeResult &result
) {
    CryptoProvider::secureZero(&result, sizeof(result));
    result.status = ControllerRotationRuntimeStatus::InvalidArgument;
    if (workspace == nullptr ||
        workspace_capacity < kControllerRotationRuntimeWorkspaceBytes ||
        reinterpret_cast<uintptr_t>(workspace) % kRuntimeWorkingAlignment != 0) {
        return result.status;
    }
    ControllerRotationRuntimeWorkingSet &working =
        *reinterpret_cast<ControllerRotationRuntimeWorkingSet *>(
            workspace + kRuntimeWorkingOffset);
    CryptoProvider::secureZero(&working, sizeof(working));
    ControllerRotationRuntimeWorkingSetGuard working_guard(working);
    ControllerAuthorityStateView &view = working.view;
    ControllerAuthorityStateView &candidate = working.candidate;
    ControllerAuthorityStateView &readback = working.readback;
    ControllerRotationRecovery &recovery = working.recovery;
    ControllerRotationRecord &current = working.current;
    ControllerRotationRecord &finalized = working.finalized;
    if (authority_state.loadControllerAuthority(view) !=
            ControllerAuthorityStateStatus::Ok ||
        !authorityViewValid(view)) {
        result.status = ControllerRotationRuntimeStatus::AuthorityStateFailure;
        CryptoProvider::secureZero(&view, sizeof(view));
        return result.status;
    }

    recovery = recoverControllerRotation(journal, workspace, workspace_capacity);
    if (!view.paired) {
        result.status = recovery.status == ControllerRotationRecoveryStatus::Absent
            ? ControllerRotationRuntimeStatus::Unpaired
            : ControllerRotationRuntimeStatus::IdentityMismatch;
        CryptoProvider::secureZero(&recovery, sizeof(recovery));
        CryptoProvider::secureZero(&view, sizeof(view));
        return result.status;
    }

    if (recovery.status == ControllerRotationRecoveryStatus::Absent) {
        if (initializeControllerRotation(
                view.board_id, view.controller_epoch, view.active, current) !=
                ControllerRotationStatus::Advanced ||
            initializeControllerRotationMirrors(
                journal, current, workspace, workspace_capacity) !=
                ControllerRotationRecoveryStatus::Verified) {
            result.status = ControllerRotationRuntimeStatus::JournalFailure;
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&recovery, sizeof(recovery));
            CryptoProvider::secureZero(&view, sizeof(view));
            return result.status;
        }
        result.status = ControllerRotationRuntimeStatus::Initialized;
        result.record = current;
        CryptoProvider::secureZero(&current, sizeof(current));
        CryptoProvider::secureZero(&recovery, sizeof(recovery));
        CryptoProvider::secureZero(&view, sizeof(view));
        return result.status;
    }

    if (recovery.status == ControllerRotationRecoveryStatus::RepairRequired) {
        if (repairControllerRotationMirror(
                journal, recovery, workspace, workspace_capacity) !=
                ControllerRotationRecoveryStatus::Verified) {
            result.status = ControllerRotationRuntimeStatus::JournalFailure;
            CryptoProvider::secureZero(&recovery, sizeof(recovery));
            CryptoProvider::secureZero(&view, sizeof(view));
            return result.status;
        }
        recovery = recoverControllerRotation(
            journal, workspace, workspace_capacity);
    }
    if (recovery.status != ControllerRotationRecoveryStatus::Verified) {
        result.status = ControllerRotationRuntimeStatus::JournalFailure;
        CryptoProvider::secureZero(&recovery, sizeof(recovery));
        CryptoProvider::secureZero(&view, sizeof(view));
        return result.status;
    }

    current = recovery.record;
    bool reconciled = false;
    if (current.phase == ControllerRotationPhase::Committed ||
        current.phase == ControllerRotationPhase::PhysicalCommitted) {
        if (!authorityViewMatches(view, current, current.active)) {
            if (!authorityViewMatches(view, current, current.retiring)) {
                result.status = ControllerRotationRuntimeStatus::IdentityMismatch;
                CryptoProvider::secureZero(&current, sizeof(current));
                CryptoProvider::secureZero(&recovery, sizeof(recovery));
                CryptoProvider::secureZero(&view, sizeof(view));
                return result.status;
            }
            candidate = view;
            candidate.active = current.active;
            if (authority_state.commitControllerAuthority(view, candidate) !=
                    ControllerAuthorityStateStatus::Ok) {
                result.status =
                    ControllerRotationRuntimeStatus::AuthorityCommitFailure;
                CryptoProvider::secureZero(&candidate, sizeof(candidate));
                CryptoProvider::secureZero(&current, sizeof(current));
                CryptoProvider::secureZero(&recovery, sizeof(recovery));
                CryptoProvider::secureZero(&view, sizeof(view));
                return result.status;
            }
            CryptoProvider::secureZero(&readback, sizeof(readback));
            const bool committed =
                authority_state.loadControllerAuthority(readback) ==
                    ControllerAuthorityStateStatus::Ok &&
                authorityViewExact(readback, candidate);
            CryptoProvider::secureZero(&readback, sizeof(readback));
            CryptoProvider::secureZero(&candidate, sizeof(candidate));
            if (!committed) {
                result.status =
                    ControllerRotationRuntimeStatus::AuthorityCommitFailure;
                CryptoProvider::secureZero(&current, sizeof(current));
                CryptoProvider::secureZero(&recovery, sizeof(recovery));
                CryptoProvider::secureZero(&view, sizeof(view));
                return result.status;
            }
            reconciled = true;
        }
        CryptoProvider::secureZero(&finalized, sizeof(finalized));
        if (finalizeControllerRotation(current, finalized) !=
                ControllerRotationStatus::Advanced ||
            commitControllerRotationSuccessor(
                journal, current, finalized, workspace, workspace_capacity) !=
                ControllerRotationRecoveryStatus::Verified) {
            result.status = ControllerRotationRuntimeStatus::JournalFailure;
            CryptoProvider::secureZero(&finalized, sizeof(finalized));
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&recovery, sizeof(recovery));
            CryptoProvider::secureZero(&view, sizeof(view));
            return result.status;
        }
        recovery = recoverControllerRotation(
            journal, workspace, workspace_capacity);
        if (recovery.status == ControllerRotationRecoveryStatus::RepairRequired) {
            if (repairControllerRotationMirror(
                    journal, recovery, workspace, workspace_capacity) !=
                    ControllerRotationRecoveryStatus::Verified) {
                result.status = ControllerRotationRuntimeStatus::JournalFailure;
                CryptoProvider::secureZero(&finalized, sizeof(finalized));
                CryptoProvider::secureZero(&current, sizeof(current));
                CryptoProvider::secureZero(&recovery, sizeof(recovery));
                CryptoProvider::secureZero(&view, sizeof(view));
                return result.status;
            }
            recovery = recoverControllerRotation(
                journal, workspace, workspace_capacity);
        }
        if (recovery.status != ControllerRotationRecoveryStatus::Verified) {
            result.status = ControllerRotationRuntimeStatus::JournalFailure;
            CryptoProvider::secureZero(&finalized, sizeof(finalized));
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&recovery, sizeof(recovery));
            CryptoProvider::secureZero(&view, sizeof(view));
            return result.status;
        }
        current = recovery.record;
        CryptoProvider::secureZero(&finalized, sizeof(finalized));
    }

    CryptoProvider::secureZero(&readback, sizeof(readback));
    const bool exact_state =
        authority_state.loadControllerAuthority(readback) ==
            ControllerAuthorityStateStatus::Ok &&
        authorityViewMatches(readback, current, current.active);
    CryptoProvider::secureZero(&readback, sizeof(readback));
    if (!exact_state) {
        result.status = ControllerRotationRuntimeStatus::IdentityMismatch;
    } else {
        result.status = reconciled
            ? ControllerRotationRuntimeStatus::ReconciledCommitted
            : ControllerRotationRuntimeStatus::Ready;
        result.record = current;
    }
    CryptoProvider::secureZero(&current, sizeof(current));
    CryptoProvider::secureZero(&recovery, sizeof(recovery));
    CryptoProvider::secureZero(&view, sizeof(view));
    return result.status;
}

ControllerRotationRuntimeResult reconcileControllerRotationRuntime(
    ControllerRotationBlobStore &journal,
    ControllerAuthorityStateStore &authority_state,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    ControllerRotationRuntimeResult result = {};
    (void)reconcileControllerRotationRuntimeInto(
        journal, authority_state, workspace, workspace_capacity, result);
    return result;
}

} // namespace production
} // namespace rangelink
