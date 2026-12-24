#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_core/alias.h"
#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace core {

constexpr size_t kRegistrationCapacity = 8;
constexpr size_t kRegistrationRequestCacheCapacity = 16;
constexpr uint8_t kInvalidRecordIndex = 0xFFU;

enum class RegistrationState : uint8_t {
    Unregistered = 0,
    Pending,
    Approved,
    Rejected,
    Expired,
    Revoked,
};

enum class RegistrationDecision : uint8_t {
    Approve = 0,
    Reject,
    Expire,
};

enum class RegistryStatus : uint8_t {
    Applied = 0,
    DuplicateRequest,
    DuplicateOperation,
    InvalidAlias,
    InvalidEpoch,
    RequestIdConflict,
    RequestMismatch,
    RequestConflict,
    StaleEpoch,
    EpochMismatch,
    RevokedDominates,
    AlreadyApproved,
    InvalidTransition,
    NotFound,
    RecordCapacityFull,
    RequestCacheFull,
};

struct RegistrationRequest {
    DeviceId device_id;
    RequestId request_id;
    PublicKeyFingerprint public_key_fingerprint;
    Alias alias;
    uint64_t epoch;
};

struct RegistrationRecord {
    bool occupied;
    bool tombstone;
    DeviceId device_id;
    RequestId active_request_id;
    PublicKeyFingerprint public_key_fingerprint;
    Alias alias;
    RegistrationState state;
    uint64_t epoch;
};

struct RegistryResult {
    RegistryStatus status;
    RegistryStatus original_status;
    RegistrationState state;
    uint64_t epoch;
    uint8_t record_index;
};

class RegistrationRegistry {
public:
    RegistrationRegistry();

    RegistryResult submitRequest(const RegistrationRequest &request);
    RegistryResult applyDecision(
        const DeviceId &device_id,
        const RequestId &request_id,
        RegistrationDecision decision,
        uint64_t epoch
    );
    RegistryResult revoke(const DeviceId &device_id, uint64_t epoch);

    const RegistrationRecord *find(const DeviceId &device_id) const;
    const RegistrationRecord *recordAt(size_t index) const;
    size_t recordCount() const;
    size_t requestCacheSize() const;

private:
    struct RequestCacheEntry {
        bool occupied;
        RegistrationRequest request;
        RegistryStatus result_status;
        RegistrationState resulting_state;
        uint64_t resulting_epoch;
        uint8_t record_index;
    };

    RegistrationRecord records_[kRegistrationCapacity];
    RequestCacheEntry request_cache_[kRegistrationRequestCacheCapacity];
    size_t record_count_;
    size_t request_cache_count_;
    size_t request_cache_cursor_;

    int findRecordIndex(const DeviceId &device_id) const;
    int findFreeRecordIndex() const;
    int findRequestCacheIndex(const RequestId &request_id) const;
    int findRequestCacheInsertIndex() const;
    bool requestCacheEntryIsCurrent(size_t cache_index) const;
    bool requestsEqual(const RegistrationRequest &left, const RegistrationRequest &right) const;
    RegistryResult resultFor(
        RegistryStatus status,
        RegistrationState state,
        uint64_t epoch,
        int record_index
    ) const;
    void cacheResult(
        int cache_index,
        const RegistrationRequest &request,
        const RegistryResult &result
    );
    void setPendingRecord(int index, const RegistrationRequest &request);
    void makeTombstone(int index, const DeviceId &device_id, uint64_t epoch);
};

} // namespace core
} // namespace rangelink
