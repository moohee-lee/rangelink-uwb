#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/signed_ota.h"

namespace rangelink {
namespace production {

constexpr uint16_t kRole1CutoverParkingRequestSchemaVersion = 1;
constexpr size_t kRole1CutoverParkingRequestEncodedBytes = 336;

enum class Role1CutoverParkingRequestStatus : uint8_t {
    Ok = 0,
    Empty,
    AlreadyStaged,
    InvalidArgument,
    BadMagic,
    UnsupportedSchema,
    LengthMismatch,
    InvalidField,
    DigestMismatch,
    CrcMismatch,
    IoFailure,
    ReadbackFailure,
    DivergentSlots,
    IdempotencyConflict,
    ResourceLimit,
    HashFailure,
    Quarantined,
};

struct Role1CutoverParkingRequestRecord {
    uint64_t generation;
    uint64_t board_epoch;
    core::FixedBytes<16> board_id;
    core::FixedBytes<16> pairing_credential_id;
    uint32_t credential_key_id;
    uint64_t credential_generation;
    uint64_t credential_epoch;
    core::RequestId campaign_operation_id;
    uint8_t signed_operational_manifest[kOtaManifestV2Bytes];
};

class Role1CutoverParkingRequestBlobStore {
public:
    virtual ~Role1CutoverParkingRequestBlobStore() {}
    virtual bool readRole1CutoverParkingRequestSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool writeRole1CutoverParkingRequestSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

enum class Role1CutoverParkingFreshCommitStatus : uint8_t {
    NeverAttempted = 0,
    DurableCommit,
    StageFailure,
    CommitUncertain,
    ReopenFailure,
};

// Backend for the protected NVS adapter. A false commit is deliberately
// "uncertain": media may be durable even when the API reports an error.
// FreshCommit... always closes and reopens before any readback is possible.
class Role1CutoverParkingFreshCommitBackend {
public:
    virtual ~Role1CutoverParkingFreshCommitBackend() {}
    virtual bool freshOpen() = 0;
    virtual void close() = 0;
    virtual bool ready() const = 0;
    virtual bool read(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool stage(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
    virtual bool commit() = 0;
};

class FreshCommitRole1CutoverParkingRequestBlobStore final
    : public Role1CutoverParkingRequestBlobStore {
public:
    explicit FreshCommitRole1CutoverParkingRequestBlobStore(
        Role1CutoverParkingFreshCommitBackend &backend
    );
    ~FreshCommitRole1CutoverParkingRequestBlobStore() override;

    bool begin();
    void end();
    bool ready() const;
    Role1CutoverParkingFreshCommitStatus lastWriteStatus() const;
    bool readRole1CutoverParkingRequestSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    bool writeRole1CutoverParkingRequestSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

private:
    Role1CutoverParkingFreshCommitBackend &backend_;
    bool ready_;
    Role1CutoverParkingFreshCommitStatus last_write_status_;
};

Role1CutoverParkingRequestStatus encodeRole1CutoverParkingRequest(
    const Role1CutoverParkingRequestRecord &record,
    uint8_t output[kRole1CutoverParkingRequestEncodedBytes]
);

Role1CutoverParkingRequestStatus decodeRole1CutoverParkingRequest(
    const uint8_t *input,
    size_t length,
    Role1CutoverParkingRequestRecord &record
);

bool role1CutoverParkingRequestsEqual(
    const Role1CutoverParkingRequestRecord &left,
    const Role1CutoverParkingRequestRecord &right
);

class AtomicRole1CutoverParkingRequestStore final {
public:
    AtomicRole1CutoverParkingRequestStore();
    ~AtomicRole1CutoverParkingRequestStore();

    Role1CutoverParkingRequestStatus load(
        Role1CutoverParkingRequestBlobStore &store,
        Role1CutoverParkingRequestRecord &record
    );
    Role1CutoverParkingRequestStatus stageExact(
        Role1CutoverParkingRequestBlobStore &store,
        const Role1CutoverParkingRequestRecord &requested,
        Role1CutoverParkingRequestRecord &record
    );

    bool loaded() const;
    bool quarantined() const;
    const uint8_t *selectedImageSha256() const;

#if defined(RANGELINK_NATIVE_TESTING)
    // Fault injection is deliberately scoped to the host test build.  It
    // exercises the fail-closed peer policy after a record decoded cleanly,
    // where a local hashing/resource failure must never authorize repair.
    void forceInspectionFailureForTesting(
        uint8_t slot,
        Role1CutoverParkingRequestStatus status
    );
#endif

private:
    bool loaded_;
    bool quarantined_;
    Role1CutoverParkingRequestRecord current_;
    uint8_t selected_image_sha256_[32];
#if defined(RANGELINK_NATIVE_TESTING)
    Role1CutoverParkingRequestStatus forced_inspection_status_[2];
#endif
};

} // namespace production
} // namespace rangelink
