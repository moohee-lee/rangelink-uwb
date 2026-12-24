#include "rangelink_production/tls_identity_rotation.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/persistent_state.h"
#include "protocol_contract.hpp"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kMagic[4] = {'T', 'L', 'R', '1'};
constexpr uint8_t kNul[] = {0};

bool nonzero(const void *value, size_t length) {
    if (value == nullptr) return false;
    const uint8_t *bytes = static_cast<const uint8_t *>(value);
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate != 0;
}

bool zero(const void *value, size_t length) { return !nonzero(value, length); }

bool exact(const void *left, const void *right, size_t length) {
    return CryptoProvider::constantTimeEqual(
        static_cast<const uint8_t *>(left),
        static_cast<const uint8_t *>(right), length);
}

void write16(uint8_t *output, uint16_t value) {
    output[0] = static_cast<uint8_t>(value >> 8U);
    output[1] = static_cast<uint8_t>(value);
}

void write32(uint8_t *output, uint32_t value) {
    for (size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<uint8_t>(value >> (24U - index * 8U));
    }
}

void write64(uint8_t *output, uint64_t value) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (56U - index * 8U));
    }
}

uint16_t read16(const uint8_t *input) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(input[0]) << 8U) | input[1]);
}

uint32_t read32(const uint8_t *input) {
    uint32_t value = 0;
    for (size_t index = 0; index < 4; ++index) value = (value << 8U) | input[index];
    return value;
}

uint64_t read64(const uint8_t *input) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) value = (value << 8U) | input[index];
    return value;
}

bool descriptorZero(const TlsIdentityDescriptor &value) {
    return zero(&value, sizeof(value));
}

bool descriptorEqual(
    const TlsIdentityDescriptor &left,
    const TlsIdentityDescriptor &right
) {
    return left.generation == right.generation &&
        left.not_before_epoch_ms == right.not_before_epoch_ms &&
        left.not_after_epoch_ms == right.not_after_epoch_ms &&
        exact(left.certificate_sha256, right.certificate_sha256, 32) &&
        exact(left.spki_sha256, right.spki_sha256, 32) &&
        exact(left.private_key_sha256, right.private_key_sha256, 32);
}

void writeDescriptor(
    uint8_t *output,
    size_t &offset,
    const TlsIdentityDescriptor &value
) {
    write64(output + offset, value.generation); offset += 8;
    memcpy(output + offset, value.certificate_sha256, 32); offset += 32;
    memcpy(output + offset, value.spki_sha256, 32); offset += 32;
    memcpy(output + offset, value.private_key_sha256, 32); offset += 32;
    write64(output + offset, value.not_before_epoch_ms); offset += 8;
    write64(output + offset, value.not_after_epoch_ms); offset += 8;
}

void readDescriptor(
    const uint8_t *input,
    size_t &offset,
    TlsIdentityDescriptor &value
) {
    value.generation = read64(input + offset); offset += 8;
    memcpy(value.certificate_sha256, input + offset, 32); offset += 32;
    memcpy(value.spki_sha256, input + offset, 32); offset += 32;
    memcpy(value.private_key_sha256, input + offset, 32); offset += 32;
    value.not_before_epoch_ms = read64(input + offset); offset += 8;
    value.not_after_epoch_ms = read64(input + offset); offset += 8;
}

bool transactionPresent(const TlsIdentityRotationRecord &record) {
    return nonzero(record.rotation_id, 16) && nonzero(record.rotation_hash, 32);
}

bool transactionAbsent(const TlsIdentityRotationRecord &record) {
    return zero(record.rotation_id, 16) && zero(record.rotation_hash, 32);
}

TlsIdentityRotationStatus successor(
    const TlsIdentityRotationRecord &current,
    TlsIdentityRotationRecord &output
) {
    if (current.record_generation == UINT64_MAX) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityRotationStatus::GenerationExhausted;
    }
    output.record_generation = current.record_generation + 1U;
    return tlsIdentityRotationRecordValid(output)
        ? TlsIdentityRotationStatus::Advanced
        : TlsIdentityRotationStatus::InvalidRecord;
}

} // namespace

bool tlsIdentityDescriptorValid(const TlsIdentityDescriptor &descriptor) {
    return descriptor.generation != 0 &&
        descriptor.not_before_epoch_ms != 0 &&
        descriptor.not_after_epoch_ms > descriptor.not_before_epoch_ms &&
        nonzero(descriptor.certificate_sha256, 32) &&
        nonzero(descriptor.spki_sha256, 32) &&
        nonzero(descriptor.private_key_sha256, 32);
}

bool tlsIdentityRotationRecordValid(const TlsIdentityRotationRecord &record) {
    if (record.record_generation == 0 || !nonzero(record.board_id, 16) ||
        !tlsIdentityDescriptorValid(record.active) ||
        static_cast<uint8_t>(record.phase) >
            static_cast<uint8_t>(TlsIdentityRotationPhase::Finalized) ||
        nonzero(record.terminal_rotation_id, 16) !=
            nonzero(record.terminal_rotation_hash, 32)) {
        return false;
    }
    switch (record.phase) {
        case TlsIdentityRotationPhase::ActiveOld:
            return descriptorZero(record.prepared) &&
                descriptorZero(record.retiring) && transactionAbsent(record) &&
                record.probe_deadline_epoch_ms == 0 &&
                record.grace_deadline_epoch_ms == 0 &&
                zero(record.terminal_rotation_id, 16);
        case TlsIdentityRotationPhase::StagedNew:
            return tlsIdentityDescriptorValid(record.prepared) &&
                descriptorZero(record.retiring) && transactionPresent(record) &&
                record.prepared.generation == record.active.generation + 1U &&
                record.probe_deadline_epoch_ms == 0 &&
                record.grace_deadline_epoch_ms == 0;
        case TlsIdentityRotationPhase::ProbeNew:
            return tlsIdentityDescriptorValid(record.prepared) &&
                descriptorZero(record.retiring) && transactionPresent(record) &&
                record.prepared.generation == record.active.generation + 1U &&
                record.probe_deadline_epoch_ms != 0 &&
                record.grace_deadline_epoch_ms == 0;
        case TlsIdentityRotationPhase::NewAuthenticated:
            return tlsIdentityDescriptorValid(record.prepared) &&
                descriptorZero(record.retiring) && transactionPresent(record) &&
                record.prepared.generation == record.active.generation + 1U &&
                record.probe_deadline_epoch_ms != 0;
        case TlsIdentityRotationPhase::GraceOld:
            return descriptorZero(record.prepared) &&
                tlsIdentityDescriptorValid(record.retiring) &&
                record.active.generation == record.retiring.generation + 1U &&
                transactionPresent(record) &&
                record.probe_deadline_epoch_ms == 0 &&
                record.grace_deadline_epoch_ms != 0;
        case TlsIdentityRotationPhase::Finalized:
            return descriptorZero(record.prepared) &&
                descriptorZero(record.retiring) && transactionAbsent(record) &&
                record.probe_deadline_epoch_ms == 0 &&
                record.grace_deadline_epoch_ms == 0 &&
                nonzero(record.terminal_rotation_id, 16);
    }
    return false;
}

bool tlsIdentityRotationRecordsEqual(
    const TlsIdentityRotationRecord &left,
    const TlsIdentityRotationRecord &right
) {
    return left.record_generation == right.record_generation &&
        left.phase == right.phase &&
        left.probe_deadline_epoch_ms == right.probe_deadline_epoch_ms &&
        left.grace_deadline_epoch_ms == right.grace_deadline_epoch_ms &&
        exact(left.board_id, right.board_id, 16) &&
        descriptorEqual(left.active, right.active) &&
        ((descriptorZero(left.prepared) && descriptorZero(right.prepared)) ||
         descriptorEqual(left.prepared, right.prepared)) &&
        ((descriptorZero(left.retiring) && descriptorZero(right.retiring)) ||
         descriptorEqual(left.retiring, right.retiring)) &&
        exact(left.rotation_id, right.rotation_id, 16) &&
        exact(left.rotation_hash, right.rotation_hash, 32) &&
        exact(left.terminal_rotation_id, right.terminal_rotation_id, 16) &&
        exact(left.terminal_rotation_hash, right.terminal_rotation_hash, 32);
}

bool tlsIdentityRotationSuccessorValid(
    const TlsIdentityRotationRecord &previous,
    const TlsIdentityRotationRecord &candidate
) {
    if (!tlsIdentityRotationRecordValid(previous) ||
        !tlsIdentityRotationRecordValid(candidate) ||
        previous.record_generation == UINT64_MAX ||
        candidate.record_generation != previous.record_generation + 1U ||
        !exact(previous.board_id, candidate.board_id, 16)) return false;
    if ((previous.phase == TlsIdentityRotationPhase::ActiveOld ||
         previous.phase == TlsIdentityRotationPhase::Finalized) &&
        candidate.phase == TlsIdentityRotationPhase::StagedNew) {
        return descriptorEqual(previous.active, candidate.active) &&
            candidate.prepared.generation == previous.active.generation + 1U;
    }
    TlsIdentityRotationRecord expected = previous;
    expected.record_generation += 1U;
    if (previous.phase == TlsIdentityRotationPhase::StagedNew &&
        candidate.phase == TlsIdentityRotationPhase::ProbeNew) {
        expected.phase = TlsIdentityRotationPhase::ProbeNew;
        expected.probe_deadline_epoch_ms = candidate.probe_deadline_epoch_ms;
    } else if (previous.phase == TlsIdentityRotationPhase::ProbeNew &&
               candidate.phase == TlsIdentityRotationPhase::NewAuthenticated) {
        expected.phase = TlsIdentityRotationPhase::NewAuthenticated;
    } else if (previous.phase ==
                   TlsIdentityRotationPhase::NewAuthenticated &&
               candidate.phase ==
                   TlsIdentityRotationPhase::NewAuthenticated &&
               previous.grace_deadline_epoch_ms == 0 &&
               candidate.grace_deadline_epoch_ms != 0) {
        expected.grace_deadline_epoch_ms =
            candidate.grace_deadline_epoch_ms;
    } else if (previous.phase == TlsIdentityRotationPhase::NewAuthenticated &&
               candidate.phase == TlsIdentityRotationPhase::GraceOld) {
        expected.phase = TlsIdentityRotationPhase::GraceOld;
        expected.retiring = previous.active;
        expected.active = previous.prepared;
        CryptoProvider::secureZero(&expected.prepared, sizeof(expected.prepared));
        expected.probe_deadline_epoch_ms = 0;
        expected.grace_deadline_epoch_ms =
            previous.grace_deadline_epoch_ms;
    } else if (previous.phase == TlsIdentityRotationPhase::GraceOld &&
               candidate.phase == TlsIdentityRotationPhase::Finalized) {
        expected.phase = TlsIdentityRotationPhase::Finalized;
        CryptoProvider::secureZero(&expected.retiring, sizeof(expected.retiring));
        memcpy(expected.terminal_rotation_id, previous.rotation_id, 16);
        memcpy(expected.terminal_rotation_hash, previous.rotation_hash, 32);
        CryptoProvider::secureZero(expected.rotation_id, 16);
        CryptoProvider::secureZero(expected.rotation_hash, 32);
        expected.grace_deadline_epoch_ms = 0;
    } else if ((previous.phase == TlsIdentityRotationPhase::StagedNew ||
                previous.phase == TlsIdentityRotationPhase::ProbeNew) &&
               candidate.phase == TlsIdentityRotationPhase::ActiveOld) {
        expected.phase = TlsIdentityRotationPhase::ActiveOld;
        CryptoProvider::secureZero(&expected.prepared, sizeof(expected.prepared));
        CryptoProvider::secureZero(expected.rotation_id, 16);
        CryptoProvider::secureZero(expected.rotation_hash, 32);
        expected.probe_deadline_epoch_ms = 0;
    } else {
        return false;
    }
    return tlsIdentityRotationRecordsEqual(expected, candidate);
}

TlsIdentityRotationStatus computeTlsIdentityRotationManifestHash(
    const TlsIdentityRotationManifest &manifest,
    uint8_t output[32]
) {
    if (output == nullptr) return TlsIdentityRotationStatus::InvalidArgument;
    CryptoProvider::secureZero(output, 32);
    if (!nonzero(manifest.board_id, 16) || !nonzero(manifest.rotation_id, 16) ||
        manifest.from_generation == 0 ||
        !tlsIdentityDescriptorValid(manifest.candidate) ||
        manifest.activation_not_before_epoch_ms == 0 ||
        manifest.activation_not_after_epoch_ms <=
            manifest.activation_not_before_epoch_ms) {
        return TlsIdentityRotationStatus::InvalidArgument;
    }
    uint8_t preimage[176] = {};
    size_t offset = 0;
#define RL_TLS_APPEND(value, length) \
    do { memcpy(preimage + offset, (value), (length)); offset += (length); } while (false)
    RL_TLS_APPEND(manifest.board_id, 16);
    RL_TLS_APPEND(manifest.rotation_id, 16);
    write64(preimage + offset, manifest.from_generation); offset += 8;
    write64(preimage + offset, manifest.candidate.generation); offset += 8;
    RL_TLS_APPEND(manifest.candidate.certificate_sha256, 32);
    RL_TLS_APPEND(manifest.candidate.spki_sha256, 32);
    RL_TLS_APPEND(manifest.candidate.private_key_sha256, 32);
    write64(preimage + offset, manifest.candidate.not_before_epoch_ms); offset += 8;
    write64(preimage + offset, manifest.candidate.not_after_epoch_ms); offset += 8;
    write64(preimage + offset, manifest.activation_not_before_epoch_ms); offset += 8;
    write64(preimage + offset, manifest.activation_not_after_epoch_ms); offset += 8;
#undef RL_TLS_APPEND
    const ByteSpan spans[] = {
        {reinterpret_cast<const uint8_t *>(
             protocol::kLanTlsIdentityRotationManifestDomain),
         sizeof(protocol::kLanTlsIdentityRotationManifestDomain) - 1U},
        {kNul, sizeof(kNul)}, {preimage, offset},
    };
    const CryptoStatus status = offset == sizeof(preimage)
        ? CryptoProvider::sha256(spans, 3, output)
        : CryptoStatus::HashFailure;
    CryptoProvider::secureZero(preimage, sizeof(preimage));
    return status == CryptoStatus::Ok ? TlsIdentityRotationStatus::Advanced
                                      : TlsIdentityRotationStatus::InvalidRecord;
}

TlsIdentityRotationStatus initializeTlsIdentityRotation(
    const uint8_t board_id[16],
    const TlsIdentityDescriptor &active,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!nonzero(board_id, 16) || !tlsIdentityDescriptorValid(active)) {
        return TlsIdentityRotationStatus::InvalidArgument;
    }
    output.record_generation = 1;
    memcpy(output.board_id, board_id, 16);
    output.phase = TlsIdentityRotationPhase::ActiveOld;
    output.active = active;
    return tlsIdentityRotationRecordValid(output)
        ? TlsIdentityRotationStatus::Advanced
        : TlsIdentityRotationStatus::InvalidRecord;
}

TlsIdentityRotationStatus stageTlsIdentityRotation(
    const TlsIdentityRotationRecord &current,
    const TlsIdentityRotationManifest &manifest,
    const uint8_t vendor_public_key[65],
    bool certificate_and_key_verified,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!tlsIdentityRotationRecordValid(current) || vendor_public_key == nullptr ||
        !certificate_and_key_verified ||
        (current.phase != TlsIdentityRotationPhase::ActiveOld &&
         current.phase != TlsIdentityRotationPhase::Finalized)) {
        return certificate_and_key_verified
            ? TlsIdentityRotationStatus::InvalidState
            : TlsIdentityRotationStatus::CertificateRejected;
    }
    uint8_t expected[32] = {};
    const ByteSpan signed_hash[] = {{expected, sizeof(expected)}};
    const bool valid = computeTlsIdentityRotationManifestHash(
            manifest, expected) == TlsIdentityRotationStatus::Advanced &&
        exact(manifest.board_id, current.board_id, 16) &&
        manifest.from_generation == current.active.generation &&
        current.active.generation != UINT64_MAX &&
        manifest.candidate.generation == current.active.generation + 1U &&
        manifest.activation_not_before_epoch_ms >=
            manifest.candidate.not_before_epoch_ms &&
        manifest.activation_not_after_epoch_ms <=
            manifest.candidate.not_after_epoch_ms &&
        exact(expected, manifest.rotation_hash, 32) &&
        CryptoProvider::p256VerifyRawLowS(
            vendor_public_key, signed_hash, 1, manifest.vendor_signature) ==
            CryptoStatus::Ok;
    CryptoProvider::secureZero(expected, sizeof(expected));
    if (!valid) return TlsIdentityRotationStatus::AuthenticationFailure;
    output = current;
    output.phase = TlsIdentityRotationPhase::StagedNew;
    output.prepared = manifest.candidate;
    memcpy(output.rotation_id, manifest.rotation_id, 16);
    memcpy(output.rotation_hash, manifest.rotation_hash, 32);
    CryptoProvider::secureZero(output.terminal_rotation_id, 16);
    CryptoProvider::secureZero(output.terminal_rotation_hash, 32);
    return successor(current, output);
}

TlsIdentityRotationStatus beginTlsIdentityProbe(
    const TlsIdentityRotationRecord &current,
    uint64_t trusted_epoch_ms,
    uint64_t probe_deadline_epoch_ms,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!tlsIdentityRotationRecordValid(current) ||
        current.phase != TlsIdentityRotationPhase::StagedNew) {
        return TlsIdentityRotationStatus::InvalidState;
    }
    if (trusted_epoch_ms == 0) return TlsIdentityRotationStatus::TimeUntrusted;
    if (trusted_epoch_ms < current.prepared.not_before_epoch_ms ||
        trusted_epoch_ms >= current.prepared.not_after_epoch_ms ||
        probe_deadline_epoch_ms <= trusted_epoch_ms ||
        probe_deadline_epoch_ms > current.prepared.not_after_epoch_ms) {
        return TlsIdentityRotationStatus::InvalidArgument;
    }
    output = current;
    output.phase = TlsIdentityRotationPhase::ProbeNew;
    output.probe_deadline_epoch_ms = probe_deadline_epoch_ms;
    return successor(current, output);
}

TlsIdentityRotationStatus markTlsIdentityAuthenticated(
    const TlsIdentityRotationRecord &current,
    const uint8_t observed_leaf_sha256[32],
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!tlsIdentityRotationRecordValid(current) ||
        current.phase != TlsIdentityRotationPhase::ProbeNew ||
        observed_leaf_sha256 == nullptr ||
        !exact(observed_leaf_sha256, current.prepared.certificate_sha256, 32)) {
        return TlsIdentityRotationStatus::AuthenticationFailure;
    }
    output = current;
    output.phase = TlsIdentityRotationPhase::NewAuthenticated;
    return successor(current, output);
}

TlsIdentityRotationStatus activateTlsIdentityGrace(
    const TlsIdentityRotationRecord &current,
    uint64_t trusted_epoch_ms,
    uint64_t grace_deadline_epoch_ms,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!tlsIdentityRotationRecordValid(current) ||
        current.phase != TlsIdentityRotationPhase::NewAuthenticated) {
        return TlsIdentityRotationStatus::InvalidState;
    }
    if (trusted_epoch_ms == 0) return TlsIdentityRotationStatus::TimeUntrusted;
    if (trusted_epoch_ms >= current.prepared.not_after_epoch_ms ||
        current.grace_deadline_epoch_ms == 0 ||
        grace_deadline_epoch_ms != current.grace_deadline_epoch_ms ||
        grace_deadline_epoch_ms <= trusted_epoch_ms ||
        grace_deadline_epoch_ms > current.prepared.not_after_epoch_ms) {
        return TlsIdentityRotationStatus::InvalidArgument;
    }
    output = current;
    output.phase = TlsIdentityRotationPhase::GraceOld;
    output.retiring = current.active;
    output.active = current.prepared;
    CryptoProvider::secureZero(&output.prepared, sizeof(output.prepared));
    output.probe_deadline_epoch_ms = 0;
    output.grace_deadline_epoch_ms = grace_deadline_epoch_ms;
    return successor(current, output);
}

TlsIdentityRotationStatus prepareTlsIdentityGrace(
    const TlsIdentityRotationRecord &current,
    uint64_t trusted_epoch_ms,
    uint64_t grace_deadline_epoch_ms,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!tlsIdentityRotationRecordValid(current) ||
        current.phase != TlsIdentityRotationPhase::NewAuthenticated ||
        current.grace_deadline_epoch_ms != 0) {
        return TlsIdentityRotationStatus::InvalidState;
    }
    if (trusted_epoch_ms == 0) return TlsIdentityRotationStatus::TimeUntrusted;
    if (trusted_epoch_ms >= current.prepared.not_after_epoch_ms ||
        grace_deadline_epoch_ms <= trusted_epoch_ms ||
        grace_deadline_epoch_ms > current.prepared.not_after_epoch_ms) {
        return TlsIdentityRotationStatus::InvalidArgument;
    }
    output = current;
    output.grace_deadline_epoch_ms = grace_deadline_epoch_ms;
    return successor(current, output);
}

TlsIdentityRotationStatus recoverActivatedTlsIdentityGrace(
    const TlsIdentityRotationRecord &current,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!tlsIdentityRotationRecordValid(current) ||
        current.phase != TlsIdentityRotationPhase::NewAuthenticated ||
        current.grace_deadline_epoch_ms == 0) {
        return TlsIdentityRotationStatus::InvalidState;
    }
    output = current;
    output.phase = TlsIdentityRotationPhase::GraceOld;
    output.retiring = current.active;
    output.active = current.prepared;
    CryptoProvider::secureZero(&output.prepared, sizeof(output.prepared));
    output.probe_deadline_epoch_ms = 0;
    return successor(current, output);
}

TlsIdentityRotationStatus finalizeTlsIdentityRotation(
    const TlsIdentityRotationRecord &current,
    uint64_t trusted_epoch_ms,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!tlsIdentityRotationRecordValid(current) ||
        current.phase != TlsIdentityRotationPhase::GraceOld) {
        return TlsIdentityRotationStatus::InvalidState;
    }
    if (trusted_epoch_ms == 0) return TlsIdentityRotationStatus::TimeUntrusted;
    if (trusted_epoch_ms < current.grace_deadline_epoch_ms) {
        return TlsIdentityRotationStatus::InvalidState;
    }
    output = current;
    output.phase = TlsIdentityRotationPhase::Finalized;
    CryptoProvider::secureZero(&output.retiring, sizeof(output.retiring));
    memcpy(output.terminal_rotation_id, current.rotation_id, 16);
    memcpy(output.terminal_rotation_hash, current.rotation_hash, 32);
    CryptoProvider::secureZero(output.rotation_id, 16);
    CryptoProvider::secureZero(output.rotation_hash, 32);
    output.grace_deadline_epoch_ms = 0;
    return successor(current, output);
}

TlsIdentityRotationStatus abortUnprovenTlsIdentityRotation(
    const TlsIdentityRotationRecord &current,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (!tlsIdentityRotationRecordValid(current) ||
        (current.phase != TlsIdentityRotationPhase::StagedNew &&
         current.phase != TlsIdentityRotationPhase::ProbeNew)) {
        return TlsIdentityRotationStatus::InvalidState;
    }
    output = current;
    output.phase = TlsIdentityRotationPhase::ActiveOld;
    CryptoProvider::secureZero(&output.prepared, sizeof(output.prepared));
    CryptoProvider::secureZero(output.rotation_id, 16);
    CryptoProvider::secureZero(output.rotation_hash, 32);
    output.probe_deadline_epoch_ms = 0;
    return successor(current, output);
}

TlsIdentityRotationRecoveryStatus encodeTlsIdentityRotationRecord(
    const TlsIdentityRotationRecord &record,
    uint8_t *output,
    size_t capacity
) {
    if (output == nullptr || capacity < kTlsIdentityRotationRecordBytes) {
        return TlsIdentityRotationRecoveryStatus::InvalidArgument;
    }
    if (!tlsIdentityRotationRecordValid(record)) {
        return TlsIdentityRotationRecoveryStatus::Corrupt;
    }
    size_t offset = 0;
    memcpy(output + offset, kMagic, 4); offset += 4;
    write16(output + offset, kTlsIdentityRotationSchemaVersion); offset += 2;
    write16(output + offset, kTlsIdentityRotationRecordBytes); offset += 2;
    write64(output + offset, record.record_generation); offset += 8;
    memcpy(output + offset, record.board_id, 16); offset += 16;
    output[offset++] = static_cast<uint8_t>(record.phase);
    output[offset++] = 0; output[offset++] = 0; output[offset++] = 0;
    writeDescriptor(output, offset, record.active);
    writeDescriptor(output, offset, record.prepared);
    writeDescriptor(output, offset, record.retiring);
    memcpy(output + offset, record.rotation_id, 16); offset += 16;
    memcpy(output + offset, record.rotation_hash, 32); offset += 32;
    write64(output + offset, record.probe_deadline_epoch_ms); offset += 8;
    write64(output + offset, record.grace_deadline_epoch_ms); offset += 8;
    memcpy(output + offset, record.terminal_rotation_id, 16); offset += 16;
    memcpy(output + offset, record.terminal_rotation_hash, 32); offset += 32;
    if (offset != kTlsIdentityRotationRecordBytes - 4U) {
        CryptoProvider::secureZero(output, kTlsIdentityRotationRecordBytes);
        return TlsIdentityRotationRecoveryStatus::Corrupt;
    }
    write32(output + offset, crc32(output, offset));
    return TlsIdentityRotationRecoveryStatus::Verified;
}

TlsIdentityRotationRecoveryStatus decodeTlsIdentityRotationRecord(
    const uint8_t *input,
    size_t length,
    TlsIdentityRotationRecord &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (input == nullptr) return TlsIdentityRotationRecoveryStatus::InvalidArgument;
    if (length != kTlsIdentityRotationRecordBytes ||
        memcmp(input, kMagic, 4) != 0) {
        return TlsIdentityRotationRecoveryStatus::Corrupt;
    }
    if (read16(input + 4) > kTlsIdentityRotationSchemaVersion) {
        return TlsIdentityRotationRecoveryStatus::FutureSchema;
    }
    if (read16(input + 4) != kTlsIdentityRotationSchemaVersion ||
        read16(input + 6) != kTlsIdentityRotationRecordBytes ||
        input[33] != 0 || input[34] != 0 || input[35] != 0 ||
        read32(input + length - 4U) != crc32(input, length - 4U)) {
        return TlsIdentityRotationRecoveryStatus::Corrupt;
    }
    size_t offset = 8;
    output.record_generation = read64(input + offset); offset += 8;
    memcpy(output.board_id, input + offset, 16); offset += 16;
    output.phase = static_cast<TlsIdentityRotationPhase>(input[offset++]);
    offset += 3;
    readDescriptor(input, offset, output.active);
    readDescriptor(input, offset, output.prepared);
    readDescriptor(input, offset, output.retiring);
    memcpy(output.rotation_id, input + offset, 16); offset += 16;
    memcpy(output.rotation_hash, input + offset, 32); offset += 32;
    output.probe_deadline_epoch_ms = read64(input + offset); offset += 8;
    output.grace_deadline_epoch_ms = read64(input + offset); offset += 8;
    memcpy(output.terminal_rotation_id, input + offset, 16); offset += 16;
    memcpy(output.terminal_rotation_hash, input + offset, 32); offset += 32;
    if (offset != length - 4U || !tlsIdentityRotationRecordValid(output)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityRotationRecoveryStatus::Corrupt;
    }
    uint8_t canonical[kTlsIdentityRotationRecordBytes] = {};
    const bool canonical_ok = encodeTlsIdentityRotationRecord(
            output, canonical, sizeof(canonical)) ==
            TlsIdentityRotationRecoveryStatus::Verified &&
        exact(canonical, input, sizeof(canonical));
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (!canonical_ok) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return TlsIdentityRotationRecoveryStatus::Corrupt;
    }
    return TlsIdentityRotationRecoveryStatus::Verified;
}

namespace {

TlsIdentityRotationRecovery recoveryResult(
    TlsIdentityRotationRecoveryStatus status
) {
    TlsIdentityRotationRecovery result = {};
    result.status = status;
    result.active_slot = 0xFF;
    result.repair_slot = 0xFF;
    return result;
}

void finishRecovery(
    TlsIdentityRotationRecovery &result,
    bool preserve_record,
    uint8_t *workspace,
    size_t capacity,
    TlsIdentityRotationRecord &second
) {
    if (!preserve_record) {
        CryptoProvider::secureZero(&result.record, sizeof(result.record));
    }
    CryptoProvider::secureZero(&second, sizeof(second));
    if (workspace != nullptr && capacity >= kTlsIdentityRotationWorkspaceBytes) {
        CryptoProvider::secureZero(workspace, kTlsIdentityRotationWorkspaceBytes);
    }
}

TlsIdentityRotationRecoveryStatus writeVerify(
    TlsIdentityRotationBlobStore &store,
    uint8_t slot,
    const uint8_t *image,
    uint8_t *readback
) {
    if (store.writeTlsIdentityRotationSlot(
            slot, image, kTlsIdentityRotationRecordBytes) !=
        TlsIdentityRotationStorageStatus::Ok) {
        return TlsIdentityRotationRecoveryStatus::StorageFailure;
    }
    size_t length = 0;
    if (store.readTlsIdentityRotationSlot(
            slot, readback, kTlsIdentityRotationRecordBytes, length) !=
            TlsIdentityRotationStorageStatus::Ok ||
        length != kTlsIdentityRotationRecordBytes ||
        !exact(image, readback, kTlsIdentityRotationRecordBytes)) {
        return TlsIdentityRotationRecoveryStatus::ReadbackFailure;
    }
    TlsIdentityRotationRecord decoded = {};
    const TlsIdentityRotationRecoveryStatus status =
        decodeTlsIdentityRotationRecord(readback, length, decoded);
    CryptoProvider::secureZero(&decoded, sizeof(decoded));
    return status;
}

} // namespace

TlsIdentityRotationRecoveryStatus recoverTlsIdentityRotationInto(
    TlsIdentityRotationBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity,
    TlsIdentityRotationRecovery &result
) {
    CryptoProvider::secureZero(&result, sizeof(result));
    result.status = TlsIdentityRotationRecoveryStatus::InvalidArgument;
    result.active_slot = 0xFF;
    result.repair_slot = 0xFF;
    if (workspace == nullptr ||
        workspace_capacity < kTlsIdentityRotationWorkspaceBytes ||
        reinterpret_cast<uintptr_t>(workspace) %
                alignof(TlsIdentityRotationRecord) != 0) return result.status;
    TlsIdentityRotationRecord &first_record = result.record;
    TlsIdentityRotationRecord &second_record =
        *reinterpret_cast<TlsIdentityRotationRecord *>(
            workspace + kTlsIdentityRotationScratchRecordOffset);
    CryptoProvider::secureZero(&second_record, sizeof(second_record));
    uint8_t *first = workspace;
    uint8_t *second = workspace + kTlsIdentityRotationRecordBytes;
    uint8_t *reread = second + kTlsIdentityRotationRecordBytes;
    size_t lengths[2] = {};
    const TlsIdentityRotationStorageStatus reads[2] = {
        store.readTlsIdentityRotationSlot(
            0, first, kTlsIdentityRotationRecordBytes, lengths[0]),
        store.readTlsIdentityRotationSlot(
            1, second, kTlsIdentityRotationRecordBytes, lengths[1]),
    };
    if (reads[0] == TlsIdentityRotationStorageStatus::IoFailure ||
        reads[1] == TlsIdentityRotationStorageStatus::IoFailure) {
        result.status = TlsIdentityRotationRecoveryStatus::StorageFailure;
        finishRecovery(result, false, workspace, workspace_capacity,
                       second_record);
        return result.status;
    }
    const bool empty[2] = {
        reads[0] == TlsIdentityRotationStorageStatus::Empty,
        reads[1] == TlsIdentityRotationStorageStatus::Empty,
    };
    if (empty[0] && empty[1]) {
        result.status = TlsIdentityRotationRecoveryStatus::Absent;
        finishRecovery(result, false, workspace, workspace_capacity,
                       second_record);
        return result.status;
    }
    const TlsIdentityRotationRecoveryStatus decoded[2] = {
        empty[0] ? TlsIdentityRotationRecoveryStatus::Absent
                 : decodeTlsIdentityRotationRecord(
                       first, lengths[0], first_record),
        empty[1] ? TlsIdentityRotationRecoveryStatus::Absent
                 : decodeTlsIdentityRotationRecord(
                       second, lengths[1], second_record),
    };
    if (decoded[0] == TlsIdentityRotationRecoveryStatus::FutureSchema ||
        decoded[1] == TlsIdentityRotationRecoveryStatus::FutureSchema) {
        result.status = TlsIdentityRotationRecoveryStatus::FutureSchema;
        finishRecovery(result, false, workspace, workspace_capacity,
                       second_record);
        return result.status;
    }
    const bool valid[2] = {
        decoded[0] == TlsIdentityRotationRecoveryStatus::Verified,
        decoded[1] == TlsIdentityRotationRecoveryStatus::Verified,
    };
    uint8_t selected = 0xFF;
    bool repair = false;
    if (valid[0] && valid[1]) {
        if (first_record.record_generation == second_record.record_generation) {
            if (!exact(first, second, kTlsIdentityRotationRecordBytes)) {
                result.status = TlsIdentityRotationRecoveryStatus::Divergent;
                finishRecovery(result, false, workspace, workspace_capacity,
                               second_record);
                return result.status;
            }
            selected = 0;
        } else {
            const uint8_t newer = first_record.record_generation >
                    second_record.record_generation ? 0 : 1;
            const TlsIdentityRotationRecord &newer_record = newer == 0
                ? first_record : second_record;
            const TlsIdentityRotationRecord &older_record = newer == 0
                ? second_record : first_record;
            if (!tlsIdentityRotationSuccessorValid(older_record, newer_record)) {
                result.status = TlsIdentityRotationRecoveryStatus::GenerationGap;
                finishRecovery(result, false, workspace, workspace_capacity,
                               second_record);
                return result.status;
            }
            selected = newer;
            repair = true;
        }
    } else if (valid[0] || valid[1]) {
        selected = valid[0] ? 0 : 1;
        repair = true;
    } else {
        result.status = TlsIdentityRotationRecoveryStatus::Corrupt;
        finishRecovery(result, false, workspace, workspace_capacity,
                       second_record);
        return result.status;
    }
    const uint8_t *selected_image = selected == 0 ? first : second;
    size_t reread_length = 0;
    if (store.readTlsIdentityRotationSlot(
            selected, reread, kTlsIdentityRotationRecordBytes,
            reread_length) != TlsIdentityRotationStorageStatus::Ok ||
        reread_length != kTlsIdentityRotationRecordBytes ||
        !exact(selected_image, reread, kTlsIdentityRotationRecordBytes)) {
        result.status = TlsIdentityRotationRecoveryStatus::SelectedSlotChanged;
        finishRecovery(result, false, workspace, workspace_capacity,
                       second_record);
        return result.status;
    }
    result.status = repair ? TlsIdentityRotationRecoveryStatus::RepairRequired
                           : TlsIdentityRotationRecoveryStatus::Verified;
    result.active_slot = selected;
    result.repair_slot = repair ? static_cast<uint8_t>(selected ^ 1U) : 0xFF;
    if (selected == 1) result.record = second_record;
    finishRecovery(result, true, workspace, workspace_capacity, second_record);
    return result.status;
}

TlsIdentityRotationRecovery recoverTlsIdentityRotation(
    TlsIdentityRotationBlobStore &store,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    TlsIdentityRotationRecovery result = recoveryResult(
        TlsIdentityRotationRecoveryStatus::InvalidArgument);
    (void)recoverTlsIdentityRotationInto(
        store, workspace, workspace_capacity, result);
    return result;
}

TlsIdentityRotationRecoveryStatus initializeTlsIdentityRotationMirrors(
    TlsIdentityRotationBlobStore &store,
    const TlsIdentityRotationRecord &initial,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kTlsIdentityRotationWorkspaceBytes ||
        initial.record_generation != 1 ||
        initial.phase != TlsIdentityRotationPhase::ActiveOld) {
        return TlsIdentityRotationRecoveryStatus::InvalidArgument;
    }
    if (recoverTlsIdentityRotation(store, workspace, workspace_capacity).status !=
        TlsIdentityRotationRecoveryStatus::Absent) {
        return TlsIdentityRotationRecoveryStatus::TransitionRejected;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kTlsIdentityRotationRecordBytes;
    TlsIdentityRotationRecoveryStatus status = encodeTlsIdentityRotationRecord(
        initial, image, kTlsIdentityRotationRecordBytes);
    if (status == TlsIdentityRotationRecoveryStatus::Verified) {
        status = writeVerify(store, 0, image, readback);
    }
    if (status == TlsIdentityRotationRecoveryStatus::Verified) {
        status = writeVerify(store, 1, image, readback);
    }
    CryptoProvider::secureZero(workspace, kTlsIdentityRotationWorkspaceBytes);
    return status;
}

TlsIdentityRotationRecoveryStatus repairTlsIdentityRotationMirror(
    TlsIdentityRotationBlobStore &store,
    const TlsIdentityRotationRecovery &recovery,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kTlsIdentityRotationWorkspaceBytes ||
        recovery.status != TlsIdentityRotationRecoveryStatus::RepairRequired ||
        recovery.active_slot > 1 || recovery.repair_slot > 1 ||
        recovery.active_slot == recovery.repair_slot ||
        !tlsIdentityRotationRecordValid(recovery.record)) {
        return TlsIdentityRotationRecoveryStatus::InvalidArgument;
    }
    TlsIdentityRotationRecovery observation = recoveryResult(
        TlsIdentityRotationRecoveryStatus::InvalidArgument);
    (void)recoverTlsIdentityRotationInto(
        store, workspace, workspace_capacity, observation);
    if (observation.status !=
            TlsIdentityRotationRecoveryStatus::RepairRequired ||
        observation.active_slot != recovery.active_slot ||
        observation.repair_slot != recovery.repair_slot ||
        !tlsIdentityRotationRecordsEqual(
            observation.record, recovery.record)) {
        CryptoProvider::secureZero(&observation, sizeof(observation));
        return TlsIdentityRotationRecoveryStatus::SelectedSlotChanged;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kTlsIdentityRotationRecordBytes;
    TlsIdentityRotationRecoveryStatus status = encodeTlsIdentityRotationRecord(
        observation.record, image, kTlsIdentityRotationRecordBytes);
    if (status == TlsIdentityRotationRecoveryStatus::Verified) {
        status = writeVerify(store, observation.repair_slot, image, readback);
    }
    CryptoProvider::secureZero(workspace, kTlsIdentityRotationWorkspaceBytes);
    if (status != TlsIdentityRotationRecoveryStatus::Verified) {
        CryptoProvider::secureZero(&observation, sizeof(observation));
        return status;
    }
    (void)recoverTlsIdentityRotationInto(
        store, workspace, workspace_capacity, observation);
    const bool repaired =
        observation.status == TlsIdentityRotationRecoveryStatus::Verified &&
        tlsIdentityRotationRecordsEqual(observation.record, recovery.record);
    CryptoProvider::secureZero(&observation, sizeof(observation));
    return repaired
        ? TlsIdentityRotationRecoveryStatus::Verified
        : TlsIdentityRotationRecoveryStatus::ReadbackFailure;
}

TlsIdentityRotationRecoveryStatus commitTlsIdentityRotationSuccessor(
    TlsIdentityRotationBlobStore &store,
    const TlsIdentityRotationRecord &expected,
    const TlsIdentityRotationRecord &candidate,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    if (workspace == nullptr ||
        workspace_capacity < kTlsIdentityRotationWorkspaceBytes ||
        !tlsIdentityRotationSuccessorValid(expected, candidate)) {
        return TlsIdentityRotationRecoveryStatus::TransitionRejected;
    }
    TlsIdentityRotationRecovery current = recoveryResult(
        TlsIdentityRotationRecoveryStatus::InvalidArgument);
    (void)recoverTlsIdentityRotationInto(
        store, workspace, workspace_capacity, current);
    if (current.status == TlsIdentityRotationRecoveryStatus::RepairRequired) {
        const TlsIdentityRotationRecoveryStatus repaired =
            repairTlsIdentityRotationMirror(
                store, current, workspace, workspace_capacity);
        if (repaired != TlsIdentityRotationRecoveryStatus::Verified) return repaired;
        (void)recoverTlsIdentityRotationInto(
            store, workspace, workspace_capacity, current);
    }
    if (current.status != TlsIdentityRotationRecoveryStatus::Verified ||
        !tlsIdentityRotationRecordsEqual(current.record, expected)) {
        return TlsIdentityRotationRecoveryStatus::SelectedSlotChanged;
    }
    uint8_t *image = workspace;
    uint8_t *readback = workspace + kTlsIdentityRotationRecordBytes;
    TlsIdentityRotationRecoveryStatus status = encodeTlsIdentityRotationRecord(
        candidate, image, kTlsIdentityRotationRecordBytes);
    const uint8_t target = current.active_slot ^ 1U;
    if (status == TlsIdentityRotationRecoveryStatus::Verified) {
        status = writeVerify(store, target, image, readback);
    }
    CryptoProvider::secureZero(workspace, kTlsIdentityRotationWorkspaceBytes);
    if (status != TlsIdentityRotationRecoveryStatus::Verified) return status;
    (void)recoverTlsIdentityRotationInto(
        store, workspace, workspace_capacity, current);
    const bool committed =
        current.status == TlsIdentityRotationRecoveryStatus::RepairRequired &&
        tlsIdentityRotationRecordsEqual(current.record, candidate)
        ;
    CryptoProvider::secureZero(&current, sizeof(current));
    return committed ? TlsIdentityRotationRecoveryStatus::Verified
                     : TlsIdentityRotationRecoveryStatus::ReadbackFailure;
}

} // namespace production
} // namespace rangelink
