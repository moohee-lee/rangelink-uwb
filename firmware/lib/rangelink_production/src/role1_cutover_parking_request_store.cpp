#include "rangelink_production/role1_cutover_parking_request_store.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kMagic[8] = {'R', 'L', 'C', 'R', 'E', 'Q', '0', '1'};
constexpr size_t kDigestOffset = 288;
constexpr size_t kReservedOffset = 320;
constexpr size_t kCrcOffset = 332;
constexpr uint8_t kDigestDomain[] =
    "RangeLink-v2/role1-cutover-parking-request-v1";

uint32_t requestCrc32(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr && length != 0) return 0;
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        crc ^= bytes[index];
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(
                -(static_cast<int32_t>(crc & 1U)));
            crc = (crc >> 1U) ^ (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~crc;
}

bool manifestCanonicalOperational(
    const uint8_t bytes[kOtaManifestV2Bytes]
) {
    OtaManifestV2 manifest = {};
    uint8_t canonical[kOtaManifestV2Bytes] = {};
    const bool valid = bytes != nullptr &&
        decodeOtaManifestV2(bytes, kOtaManifestV2Bytes, manifest) ==
            OtaStatus::Ok &&
        manifest.image_role == OtaImageRole::V5Operational &&
        encodeOtaManifestV2(manifest, canonical) == OtaStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            bytes, canonical, sizeof(canonical));
    CryptoProvider::secureZero(&manifest, sizeof(manifest));
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    return valid;
}

bool recordValid(const Role1CutoverParkingRequestRecord &record) {
    return record.generation == 1U && record.board_epoch != 0 &&
        !core::fixedBytesAreZero(record.board_id) &&
        !core::fixedBytesAreZero(record.pairing_credential_id) &&
        record.credential_key_id != 0 &&
        record.credential_generation != 0 &&
        record.credential_generation != UINT64_MAX &&
        record.credential_epoch != 0 &&
        record.credential_epoch != UINT64_MAX &&
        !core::fixedBytesAreZero(record.campaign_operation_id) &&
        manifestCanonicalOperational(record.signed_operational_manifest);
}

Role1CutoverParkingRequestStatus hashPrefix(
    const uint8_t *bytes,
    uint8_t output[32]
) {
    if (bytes == nullptr || output == nullptr) {
        return Role1CutoverParkingRequestStatus::InvalidArgument;
    }
    const ByteSpan spans[] = {
        {kDigestDomain, sizeof(kDigestDomain) - 1U},
        {bytes, kDigestOffset},
    };
    const CryptoStatus status = CryptoProvider::sha256(
        spans, sizeof(spans) / sizeof(spans[0]), output);
    if (status == CryptoStatus::Ok) {
        return Role1CutoverParkingRequestStatus::Ok;
    }
    CryptoProvider::secureZero(output, 32);
    return status == CryptoStatus::ResourceLimit
        ? Role1CutoverParkingRequestStatus::ResourceLimit
        : Role1CutoverParkingRequestStatus::HashFailure;
}

struct Inspection {
    Role1CutoverParkingRequestStatus status;
    Role1CutoverParkingRequestRecord record;
    uint8_t image[kRole1CutoverParkingRequestEncodedBytes];
    uint8_t image_sha256[32];
};

void inspect(
    Role1CutoverParkingRequestBlobStore &store,
    uint8_t slot,
    Inspection &output,
    Role1CutoverParkingRequestStatus forced_status
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    size_t length = 0;
    if (!store.readRole1CutoverParkingRequestSlot(
            slot, output.image, sizeof(output.image), length)) {
        output.status = Role1CutoverParkingRequestStatus::IoFailure;
        return;
    }
    if (length == 0) {
        output.status = Role1CutoverParkingRequestStatus::Empty;
        return;
    }
    output.status = decodeRole1CutoverParkingRequest(
        output.image, length, output.record);
    if (output.status != Role1CutoverParkingRequestStatus::Ok) return;
    if (forced_status == Role1CutoverParkingRequestStatus::HashFailure ||
        forced_status == Role1CutoverParkingRequestStatus::ResourceLimit) {
        output.status = forced_status;
        return;
    }
    const ByteSpan span = {output.image, sizeof(output.image)};
    const CryptoStatus hashed = CryptoProvider::sha256(
        &span, 1, output.image_sha256);
    if (hashed != CryptoStatus::Ok) {
        CryptoProvider::secureZero(output.image_sha256,
                                   sizeof(output.image_sha256));
        output.status = hashed == CryptoStatus::ResourceLimit
            ? Role1CutoverParkingRequestStatus::ResourceLimit
            : Role1CutoverParkingRequestStatus::HashFailure;
    }
}

bool peerRepairIsUnambiguous(
    Role1CutoverParkingRequestStatus status
) {
    // A future schema, read failure or local hash/resource failure is not a
    // torn peer.  In particular, never overwrite a CRC-valid record merely
    // because this binary does not understand its schema.
    return status == Role1CutoverParkingRequestStatus::Empty ||
        status == Role1CutoverParkingRequestStatus::CrcMismatch ||
        status == Role1CutoverParkingRequestStatus::DigestMismatch;
}

Role1CutoverParkingRequestStatus writeAndVerify(
    Role1CutoverParkingRequestBlobStore &store,
    uint8_t slot,
    const uint8_t image[kRole1CutoverParkingRequestEncodedBytes]
) {
    if (!store.writeRole1CutoverParkingRequestSlot(
            slot, image, kRole1CutoverParkingRequestEncodedBytes)) {
        return Role1CutoverParkingRequestStatus::IoFailure;
    }
    uint8_t readback[kRole1CutoverParkingRequestEncodedBytes] = {};
    size_t length = 0;
    const bool read = store.readRole1CutoverParkingRequestSlot(
        slot, readback, sizeof(readback), length);
    const bool exact = read && length == sizeof(readback) &&
        CryptoProvider::constantTimeEqual(
            image, readback, sizeof(readback));
    CryptoProvider::secureZero(readback, sizeof(readback));
    return exact ? Role1CutoverParkingRequestStatus::Ok
                 : Role1CutoverParkingRequestStatus::ReadbackFailure;
}

} // namespace

Role1CutoverParkingRequestStatus encodeRole1CutoverParkingRequest(
    const Role1CutoverParkingRequestRecord &record,
    uint8_t output[kRole1CutoverParkingRequestEncodedBytes]
) {
    if (output == nullptr) {
        return Role1CutoverParkingRequestStatus::InvalidArgument;
    }
    CryptoProvider::secureZero(
        output, kRole1CutoverParkingRequestEncodedBytes);
    if (!recordValid(record)) {
        return Role1CutoverParkingRequestStatus::InvalidField;
    }
    memcpy(output, kMagic, sizeof(kMagic));
    writeBe16(output + 8, kRole1CutoverParkingRequestSchemaVersion);
    writeBe16(output + 10,
              static_cast<uint16_t>(kRole1CutoverParkingRequestEncodedBytes));
    writeBe64(output + 12, record.generation);
    writeBe64(output + 20, record.board_epoch);
    memcpy(output + 28, record.board_id.bytes, 16);
    memcpy(output + 44, record.pairing_credential_id.bytes, 16);
    writeBe32(output + 60, record.credential_key_id);
    writeBe64(output + 64, record.credential_generation);
    writeBe64(output + 72, record.credential_epoch);
    memcpy(output + 80, record.campaign_operation_id.bytes, 16);
    memcpy(output + 96, record.signed_operational_manifest,
           sizeof(record.signed_operational_manifest));
    uint8_t digest[32] = {};
    const Role1CutoverParkingRequestStatus hashed = hashPrefix(output, digest);
    if (hashed != Role1CutoverParkingRequestStatus::Ok) {
        CryptoProvider::secureZero(
            output, kRole1CutoverParkingRequestEncodedBytes);
        return hashed;
    }
    memcpy(output + kDigestOffset, digest, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    // [320, 332) is reserved and already zero.
    writeBe32(output + kCrcOffset, requestCrc32(output, kCrcOffset));
    return Role1CutoverParkingRequestStatus::Ok;
}

Role1CutoverParkingRequestStatus decodeRole1CutoverParkingRequest(
    const uint8_t *input,
    size_t length,
    Role1CutoverParkingRequestRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr) {
        return Role1CutoverParkingRequestStatus::InvalidArgument;
    }
    if (length != kRole1CutoverParkingRequestEncodedBytes) {
        return Role1CutoverParkingRequestStatus::LengthMismatch;
    }
    if (memcmp(input, kMagic, sizeof(kMagic)) != 0) {
        return Role1CutoverParkingRequestStatus::BadMagic;
    }
    if (readBe16(input + 8) !=
            kRole1CutoverParkingRequestSchemaVersion) {
        return Role1CutoverParkingRequestStatus::UnsupportedSchema;
    }
    if (readBe16(input + 10) !=
            kRole1CutoverParkingRequestEncodedBytes) {
        return Role1CutoverParkingRequestStatus::LengthMismatch;
    }
    if (readBe32(input + kCrcOffset) !=
        requestCrc32(input, kCrcOffset)) {
        return Role1CutoverParkingRequestStatus::CrcMismatch;
    }
    for (size_t index = kReservedOffset; index < kCrcOffset; ++index) {
        if (input[index] != 0) {
            return Role1CutoverParkingRequestStatus::InvalidField;
        }
    }
    uint8_t digest[32] = {};
    const Role1CutoverParkingRequestStatus hashed = hashPrefix(input, digest);
    if (hashed != Role1CutoverParkingRequestStatus::Ok) return hashed;
    const bool digest_matches = CryptoProvider::constantTimeEqual(
        digest, input + kDigestOffset, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    if (!digest_matches) {
        return Role1CutoverParkingRequestStatus::DigestMismatch;
    }
    record.generation = readBe64(input + 12);
    record.board_epoch = readBe64(input + 20);
    memcpy(record.board_id.bytes, input + 28, 16);
    memcpy(record.pairing_credential_id.bytes, input + 44, 16);
    record.credential_key_id = readBe32(input + 60);
    record.credential_generation = readBe64(input + 64);
    record.credential_epoch = readBe64(input + 72);
    memcpy(record.campaign_operation_id.bytes, input + 80, 16);
    memcpy(record.signed_operational_manifest, input + 96,
           sizeof(record.signed_operational_manifest));
    if (!recordValid(record)) {
        CryptoProvider::secureZero(&record, sizeof(record));
        return Role1CutoverParkingRequestStatus::InvalidField;
    }
    return Role1CutoverParkingRequestStatus::Ok;
}

bool role1CutoverParkingRequestsEqual(
    const Role1CutoverParkingRequestRecord &left,
    const Role1CutoverParkingRequestRecord &right
) {
    return left.generation == right.generation &&
        left.board_epoch == right.board_epoch &&
        core::fixedBytesEqual(left.board_id, right.board_id) &&
        core::fixedBytesEqual(
            left.pairing_credential_id, right.pairing_credential_id) &&
        left.credential_key_id == right.credential_key_id &&
        left.credential_generation == right.credential_generation &&
        left.credential_epoch == right.credential_epoch &&
        core::fixedBytesEqual(
            left.campaign_operation_id, right.campaign_operation_id) &&
        CryptoProvider::constantTimeEqual(
            left.signed_operational_manifest,
            right.signed_operational_manifest,
            sizeof(left.signed_operational_manifest));
}

FreshCommitRole1CutoverParkingRequestBlobStore::
FreshCommitRole1CutoverParkingRequestBlobStore(
    Role1CutoverParkingFreshCommitBackend &backend
) : backend_(backend), ready_(false),
    last_write_status_(
        Role1CutoverParkingFreshCommitStatus::NeverAttempted) {}

FreshCommitRole1CutoverParkingRequestBlobStore::
~FreshCommitRole1CutoverParkingRequestBlobStore() { end(); }

bool FreshCommitRole1CutoverParkingRequestBlobStore::begin() {
    end();
    ready_ = backend_.freshOpen() && backend_.ready();
    return ready_;
}

void FreshCommitRole1CutoverParkingRequestBlobStore::end() {
    backend_.close();
    ready_ = false;
}

bool FreshCommitRole1CutoverParkingRequestBlobStore::ready() const {
    return ready_ && backend_.ready();
}

Role1CutoverParkingFreshCommitStatus
FreshCommitRole1CutoverParkingRequestBlobStore::lastWriteStatus() const {
    return last_write_status_;
}

bool FreshCommitRole1CutoverParkingRequestBlobStore::
readRole1CutoverParkingRequestSlot(
    uint8_t slot,
    uint8_t *output,
    size_t capacity,
    size_t &length
) {
    length = 0;
    return ready() && slot <= 1U && output != nullptr &&
        backend_.read(slot, output, capacity, length);
}

bool FreshCommitRole1CutoverParkingRequestBlobStore::
writeRole1CutoverParkingRequestSlot(
    uint8_t slot,
    const uint8_t *input,
    size_t length
) {
    if (!ready() || slot > 1U || input == nullptr ||
        length != kRole1CutoverParkingRequestEncodedBytes) {
        last_write_status_ =
            Role1CutoverParkingFreshCommitStatus::StageFailure;
        return false;
    }
    const bool staged = backend_.stage(slot, input, length);
    const bool committed = staged && backend_.commit();
    // Unconditional close discards a failed transaction's handle-local cache
    // and makes same-handle readback structurally impossible.
    backend_.close();
    ready_ = backend_.freshOpen() && backend_.ready();
    if (!ready_) {
        last_write_status_ =
            Role1CutoverParkingFreshCommitStatus::ReopenFailure;
        return false;
    }
    if (!staged) {
        last_write_status_ =
            Role1CutoverParkingFreshCommitStatus::StageFailure;
        return false;
    }
    if (!committed) {
        last_write_status_ =
            Role1CutoverParkingFreshCommitStatus::CommitUncertain;
        return false;
    }
    last_write_status_ =
        Role1CutoverParkingFreshCommitStatus::DurableCommit;
    return true;
}

AtomicRole1CutoverParkingRequestStore::
AtomicRole1CutoverParkingRequestStore()
    : loaded_(false), quarantined_(false), current_{},
      selected_image_sha256_{}
#if defined(RANGELINK_NATIVE_TESTING)
      , forced_inspection_status_{
          Role1CutoverParkingRequestStatus::Ok,
          Role1CutoverParkingRequestStatus::Ok}
#endif
      {}

AtomicRole1CutoverParkingRequestStore::
~AtomicRole1CutoverParkingRequestStore() {
    CryptoProvider::secureZero(&current_, sizeof(current_));
    CryptoProvider::secureZero(
        selected_image_sha256_, sizeof(selected_image_sha256_));
}

Role1CutoverParkingRequestStatus
AtomicRole1CutoverParkingRequestStore::load(
    Role1CutoverParkingRequestBlobStore &store,
    Role1CutoverParkingRequestRecord &record
) {
    loaded_ = false;
    CryptoProvider::secureZero(&record, sizeof(record));
    CryptoProvider::secureZero(&current_, sizeof(current_));
    CryptoProvider::secureZero(
        selected_image_sha256_, sizeof(selected_image_sha256_));
    // One resident Inspection instead of two.  Holding both slots made this a
    // 1,360-byte reachable frame, which the production stack budget rejects.
    // Each slot is still fully inspected; only its status and full-image
    // SHA-256 are retained for the selection decision, which is the same
    // identity the legacy A/B root store uses.  The selected slot is then
    // inspected a second time and must present the identical digest, so the
    // inspect/use race stays closed.
    struct SlotSummary {
        Role1CutoverParkingRequestStatus status;
        uint8_t image_sha256[32];
    };
    SlotSummary summary[2] = {};
    Inspection slot = {};
    for (uint8_t index = 0; index < 2; ++index) {
        CryptoProvider::secureZero(&slot, sizeof(slot));
        inspect(
            store, index, slot,
#if defined(RANGELINK_NATIVE_TESTING)
            forced_inspection_status_[index]
#else
            Role1CutoverParkingRequestStatus::Ok
#endif
        );
        summary[index].status = slot.status;
        memcpy(summary[index].image_sha256, slot.image_sha256,
               sizeof(summary[index].image_sha256));
    }
    CryptoProvider::secureZero(&slot, sizeof(slot));
    const bool valid_a =
        summary[0].status == Role1CutoverParkingRequestStatus::Ok;
    const bool valid_b =
        summary[1].status == Role1CutoverParkingRequestStatus::Ok;
    if (!valid_a && !valid_b) {
        const bool empty =
            summary[0].status == Role1CutoverParkingRequestStatus::Empty &&
            summary[1].status == Role1CutoverParkingRequestStatus::Empty;
        CryptoProvider::secureZero(summary, sizeof(summary));
        if (empty) {
            quarantined_ = false;
            return Role1CutoverParkingRequestStatus::Empty;
        }
        quarantined_ = true;
        return Role1CutoverParkingRequestStatus::Quarantined;
    }
    // Equal-validity divergence is decided on the full-image digests, which is
    // exactly what imageEqual() compared through constantTimeEqual before.
    if (valid_a && valid_b &&
        !CryptoProvider::constantTimeEqual(
            summary[0].image_sha256, summary[1].image_sha256,
            sizeof(summary[0].image_sha256))) {
        CryptoProvider::secureZero(summary, sizeof(summary));
        quarantined_ = true;
        return Role1CutoverParkingRequestStatus::DivergentSlots;
    }
    const uint8_t selected = valid_a ? 0U : 1U;
    const uint8_t peer = static_cast<uint8_t>(selected ^ 1U);
    if (!(valid_a && valid_b) &&
        !peerRepairIsUnambiguous(summary[peer].status)) {
        CryptoProvider::secureZero(summary, sizeof(summary));
        quarantined_ = true;
        return Role1CutoverParkingRequestStatus::Quarantined;
    }

    // Second inspection of the selected slot.  Nothing may be derived from a
    // slot whose exact image identity changed since it was inspected.
    CryptoProvider::secureZero(&slot, sizeof(slot));
    inspect(
        store, selected, slot,
#if defined(RANGELINK_NATIVE_TESTING)
        forced_inspection_status_[selected]
#else
        Role1CutoverParkingRequestStatus::Ok
#endif
    );
    if (slot.status != Role1CutoverParkingRequestStatus::Ok ||
        !CryptoProvider::constantTimeEqual(
            slot.image_sha256, summary[selected].image_sha256,
            sizeof(slot.image_sha256))) {
        CryptoProvider::secureZero(&slot, sizeof(slot));
        CryptoProvider::secureZero(summary, sizeof(summary));
        quarantined_ = true;
        return Role1CutoverParkingRequestStatus::Quarantined;
    }

    if (!(valid_a && valid_b)) {
        const Role1CutoverParkingRequestStatus repaired = writeAndVerify(
            store, peer, slot.image);
        if (repaired != Role1CutoverParkingRequestStatus::Ok) {
            CryptoProvider::secureZero(&slot, sizeof(slot));
            CryptoProvider::secureZero(summary, sizeof(summary));
            quarantined_ = false;
            return repaired;
        }
    }
    current_ = slot.record;
    record = current_;
    memcpy(selected_image_sha256_, slot.image_sha256,
           sizeof(selected_image_sha256_));
    loaded_ = true;
    quarantined_ = false;
    CryptoProvider::secureZero(&slot, sizeof(slot));
    CryptoProvider::secureZero(summary, sizeof(summary));
    return Role1CutoverParkingRequestStatus::Ok;
}

Role1CutoverParkingRequestStatus
AtomicRole1CutoverParkingRequestStore::stageExact(
    Role1CutoverParkingRequestBlobStore &store,
    const Role1CutoverParkingRequestRecord &requested,
    Role1CutoverParkingRequestRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (!recordValid(requested)) {
        return Role1CutoverParkingRequestStatus::InvalidArgument;
    }
    Role1CutoverParkingRequestRecord existing = {};
    const Role1CutoverParkingRequestStatus loaded = load(store, existing);
    if (loaded == Role1CutoverParkingRequestStatus::Ok) {
        const bool same = role1CutoverParkingRequestsEqual(
            requested, existing);
        record = existing;
        CryptoProvider::secureZero(&existing, sizeof(existing));
        return same ? Role1CutoverParkingRequestStatus::AlreadyStaged
                    : Role1CutoverParkingRequestStatus::IdempotencyConflict;
    }
    CryptoProvider::secureZero(&existing, sizeof(existing));
    if (loaded != Role1CutoverParkingRequestStatus::Empty) return loaded;
    uint8_t image[kRole1CutoverParkingRequestEncodedBytes] = {};
    Role1CutoverParkingRequestStatus status =
        encodeRole1CutoverParkingRequest(requested, image);
    if (status == Role1CutoverParkingRequestStatus::Ok) {
        status = writeAndVerify(store, 0, image);
    }
    if (status == Role1CutoverParkingRequestStatus::Ok) {
        status = writeAndVerify(store, 1, image);
    }
    CryptoProvider::secureZero(image, sizeof(image));
    if (status != Role1CutoverParkingRequestStatus::Ok) return status;
    status = load(store, record);
    if (status != Role1CutoverParkingRequestStatus::Ok ||
        !role1CutoverParkingRequestsEqual(requested, record)) {
        CryptoProvider::secureZero(&record, sizeof(record));
        quarantined_ = true;
        return status == Role1CutoverParkingRequestStatus::Ok
            ? Role1CutoverParkingRequestStatus::ReadbackFailure : status;
    }
    return Role1CutoverParkingRequestStatus::Ok;
}

bool AtomicRole1CutoverParkingRequestStore::loaded() const {
    return loaded_;
}

bool AtomicRole1CutoverParkingRequestStore::quarantined() const {
    return quarantined_;
}

const uint8_t *
AtomicRole1CutoverParkingRequestStore::selectedImageSha256() const {
    return loaded_ ? selected_image_sha256_ : nullptr;
}

#if defined(RANGELINK_NATIVE_TESTING)
void AtomicRole1CutoverParkingRequestStore::
forceInspectionFailureForTesting(
    uint8_t slot,
    Role1CutoverParkingRequestStatus status
) {
    if (slot > 1U) return;
    forced_inspection_status_[slot] =
        status == Role1CutoverParkingRequestStatus::HashFailure ||
                status == Role1CutoverParkingRequestStatus::ResourceLimit
            ? status : Role1CutoverParkingRequestStatus::Ok;
}
#endif

} // namespace production
} // namespace rangelink
