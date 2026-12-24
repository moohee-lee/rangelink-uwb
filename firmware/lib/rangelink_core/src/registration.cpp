#include "rangelink_core/registration.h"

#include <string.h>

namespace rangelink {
namespace core {
namespace {

RegistrationState decisionState(RegistrationDecision decision) {
    switch (decision) {
        case RegistrationDecision::Approve:
            return RegistrationState::Approved;
        case RegistrationDecision::Reject:
            return RegistrationState::Rejected;
        case RegistrationDecision::Expire:
            return RegistrationState::Expired;
    }
    return RegistrationState::Unregistered;
}

void clearRecordPayload(RegistrationRecord &record) {
    clearFixedBytes(record.active_request_id);
    clearFixedBytes(record.public_key_fingerprint);
    clearAlias(record.alias);
}

} // namespace

RegistrationRegistry::RegistrationRegistry()
    : record_count_(0), request_cache_count_(0), request_cache_cursor_(0) {
    memset(records_, 0, sizeof(records_));
    memset(request_cache_, 0, sizeof(request_cache_));
}

int RegistrationRegistry::findRecordIndex(const DeviceId &device_id) const {
    for (size_t index = 0; index < kRegistrationCapacity; ++index) {
        if (records_[index].occupied && fixedBytesEqual(records_[index].device_id, device_id)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

int RegistrationRegistry::findFreeRecordIndex() const {
    for (size_t index = 0; index < kRegistrationCapacity; ++index) {
        if (!records_[index].occupied) return static_cast<int>(index);
    }
    return -1;
}

int RegistrationRegistry::findRequestCacheIndex(const RequestId &request_id) const {
    for (size_t index = 0; index < kRegistrationRequestCacheCapacity; ++index) {
        if (request_cache_[index].occupied &&
            fixedBytesEqual(request_cache_[index].request.request_id, request_id)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

bool RegistrationRegistry::requestCacheEntryIsCurrent(size_t cache_index) const {
    const RequestCacheEntry &entry = request_cache_[cache_index];
    if (!entry.occupied) return false;
    const int record_index = findRecordIndex(entry.request.device_id);
    if (record_index < 0) return false;
    const RegistrationRecord &record = records_[record_index];
    return !record.tombstone &&
           fixedBytesEqual(record.active_request_id, entry.request.request_id);
}

int RegistrationRegistry::findRequestCacheInsertIndex() const {
    for (size_t index = 0; index < kRegistrationRequestCacheCapacity; ++index) {
        if (!request_cache_[index].occupied) return static_cast<int>(index);
    }
    // Preserve the request that currently owns each record. With eight records
    // and sixteen cache entries, at least half the cache remains available for
    // bounded historical idempotency results.
    for (size_t offset = 0; offset < kRegistrationRequestCacheCapacity; ++offset) {
        const size_t index = (request_cache_cursor_ + offset) %
            kRegistrationRequestCacheCapacity;
        if (!requestCacheEntryIsCurrent(index)) return static_cast<int>(index);
    }
    return -1;
}

bool RegistrationRegistry::requestsEqual(
    const RegistrationRequest &left,
    const RegistrationRequest &right
) const {
    return fixedBytesEqual(left.device_id, right.device_id) &&
           fixedBytesEqual(left.request_id, right.request_id) &&
           fixedBytesEqual(left.public_key_fingerprint, right.public_key_fingerprint) &&
           aliasesEqual(left.alias, right.alias) &&
           left.epoch == right.epoch;
}

RegistryResult RegistrationRegistry::resultFor(
    RegistryStatus status,
    RegistrationState state,
    uint64_t epoch,
    int record_index
) const {
    RegistryResult result = {};
    result.status = status;
    result.original_status = status;
    result.state = state;
    result.epoch = epoch;
    result.record_index = record_index < 0
        ? kInvalidRecordIndex
        : static_cast<uint8_t>(record_index);
    return result;
}

void RegistrationRegistry::cacheResult(
    int cache_index,
    const RegistrationRequest &request,
    const RegistryResult &result
) {
    RequestCacheEntry &entry = request_cache_[cache_index];
    if (!entry.occupied) ++request_cache_count_;
    entry.occupied = true;
    entry.request = request;
    entry.result_status = result.status;
    entry.resulting_state = result.state;
    entry.resulting_epoch = result.epoch;
    entry.record_index = result.record_index;
    request_cache_cursor_ = (static_cast<size_t>(cache_index) + 1U) %
        kRegistrationRequestCacheCapacity;
}

void RegistrationRegistry::setPendingRecord(int index, const RegistrationRequest &request) {
    RegistrationRecord &record = records_[index];
    if (!record.occupied) ++record_count_;
    record.occupied = true;
    record.tombstone = false;
    record.device_id = request.device_id;
    record.active_request_id = request.request_id;
    record.public_key_fingerprint = request.public_key_fingerprint;
    record.alias = request.alias;
    record.state = RegistrationState::Pending;
    record.epoch = request.epoch;
}

void RegistrationRegistry::makeTombstone(
    int index,
    const DeviceId &device_id,
    uint64_t epoch
) {
    RegistrationRecord &record = records_[index];
    if (!record.occupied) ++record_count_;
    record.occupied = true;
    record.tombstone = true;
    record.device_id = device_id;
    clearRecordPayload(record);
    record.state = RegistrationState::Revoked;
    record.epoch = epoch;
}

RegistryResult RegistrationRegistry::submitRequest(const RegistrationRequest &request) {
    if (request.epoch == 0) {
        return resultFor(RegistryStatus::InvalidEpoch, RegistrationState::Unregistered, 0, -1);
    }
    if (validateAlias(request.alias) != AliasStatus::Valid) {
        return resultFor(
            RegistryStatus::InvalidAlias,
            RegistrationState::Unregistered,
            request.epoch,
            -1
        );
    }

    const int cached_index = findRequestCacheIndex(request.request_id);
    if (cached_index >= 0) {
        const RequestCacheEntry &cached = request_cache_[cached_index];
        if (!requestsEqual(cached.request, request)) {
            return resultFor(
                RegistryStatus::RequestIdConflict,
                RegistrationState::Unregistered,
                request.epoch,
                -1
            );
        }
        RegistryResult duplicate = resultFor(
            RegistryStatus::DuplicateRequest,
            cached.resulting_state,
            cached.resulting_epoch,
            cached.record_index == kInvalidRecordIndex ? -1 : cached.record_index
        );
        duplicate.original_status = cached.result_status;
        return duplicate;
    }

    const int cache_index = findRequestCacheInsertIndex();
    if (cache_index < 0) {
        return resultFor(
            RegistryStatus::RequestCacheFull,
            RegistrationState::Unregistered,
            request.epoch,
            -1
        );
    }

    int record_index = findRecordIndex(request.device_id);
    RegistryResult result = {};
    if (record_index < 0) {
        record_index = findFreeRecordIndex();
        if (record_index < 0) {
            result = resultFor(
                RegistryStatus::RecordCapacityFull,
                RegistrationState::Unregistered,
                request.epoch,
                -1
            );
        } else {
            setPendingRecord(record_index, request);
            result = resultFor(
                RegistryStatus::Applied,
                RegistrationState::Pending,
                request.epoch,
                record_index
            );
        }
        cacheResult(cache_index, request, result);
        return result;
    }

    RegistrationRecord &record = records_[record_index];
    if (request.epoch < record.epoch) {
        result = resultFor(RegistryStatus::StaleEpoch, record.state, record.epoch, record_index);
    } else if (record.tombstone || record.state == RegistrationState::Revoked) {
        if (request.epoch <= record.epoch) {
            result = resultFor(
                RegistryStatus::RevokedDominates,
                RegistrationState::Revoked,
                record.epoch,
                record_index
            );
        } else {
            setPendingRecord(record_index, request);
            result = resultFor(
                RegistryStatus::Applied,
                RegistrationState::Pending,
                request.epoch,
                record_index
            );
        }
    } else if (record.state == RegistrationState::Approved) {
        result = resultFor(
            RegistryStatus::AlreadyApproved,
            RegistrationState::Approved,
            record.epoch,
            record_index
        );
    } else if (record.state == RegistrationState::Pending) {
        if (request.epoch <= record.epoch) {
            result = resultFor(
                RegistryStatus::RequestConflict,
                RegistrationState::Pending,
                record.epoch,
                record_index
            );
        } else {
            setPendingRecord(record_index, request);
            result = resultFor(
                RegistryStatus::Applied,
                RegistrationState::Pending,
                request.epoch,
                record_index
            );
        }
    } else if (record.state == RegistrationState::Rejected ||
               record.state == RegistrationState::Expired) {
        if (request.epoch <= record.epoch) {
            result = resultFor(RegistryStatus::StaleEpoch, record.state, record.epoch, record_index);
        } else {
            setPendingRecord(record_index, request);
            result = resultFor(
                RegistryStatus::Applied,
                RegistrationState::Pending,
                request.epoch,
                record_index
            );
        }
    } else {
        result = resultFor(
            RegistryStatus::InvalidTransition,
            record.state,
            record.epoch,
            record_index
        );
    }

    cacheResult(cache_index, request, result);
    return result;
}

RegistryResult RegistrationRegistry::applyDecision(
    const DeviceId &device_id,
    const RequestId &request_id,
    RegistrationDecision decision,
    uint64_t epoch
) {
    if (epoch == 0) {
        return resultFor(RegistryStatus::InvalidEpoch, RegistrationState::Unregistered, 0, -1);
    }
    const int record_index = findRecordIndex(device_id);
    if (record_index < 0) {
        return resultFor(RegistryStatus::NotFound, RegistrationState::Unregistered, epoch, -1);
    }

    RegistrationRecord &record = records_[record_index];
    if (record.tombstone || record.state == RegistrationState::Revoked) {
        return resultFor(
            RegistryStatus::RevokedDominates,
            RegistrationState::Revoked,
            record.epoch,
            record_index
        );
    }
    if (epoch < record.epoch) {
        return resultFor(RegistryStatus::StaleEpoch, record.state, record.epoch, record_index);
    }
    if (epoch > record.epoch) {
        return resultFor(RegistryStatus::EpochMismatch, record.state, record.epoch, record_index);
    }
    if (!fixedBytesEqual(record.active_request_id, request_id)) {
        return resultFor(RegistryStatus::RequestMismatch, record.state, record.epoch, record_index);
    }

    const RegistrationState target = decisionState(decision);
    if (record.state == target) {
        return resultFor(
            RegistryStatus::DuplicateOperation,
            record.state,
            record.epoch,
            record_index
        );
    }
    if (record.state != RegistrationState::Pending) {
        return resultFor(
            RegistryStatus::InvalidTransition,
            record.state,
            record.epoch,
            record_index
        );
    }

    record.state = target;
    return resultFor(RegistryStatus::Applied, record.state, record.epoch, record_index);
}

RegistryResult RegistrationRegistry::revoke(const DeviceId &device_id, uint64_t epoch) {
    if (epoch == 0) {
        return resultFor(RegistryStatus::InvalidEpoch, RegistrationState::Unregistered, 0, -1);
    }

    int record_index = findRecordIndex(device_id);
    if (record_index < 0) {
        record_index = findFreeRecordIndex();
        if (record_index < 0) {
            return resultFor(
                RegistryStatus::RecordCapacityFull,
                RegistrationState::Unregistered,
                epoch,
                -1
            );
        }
        makeTombstone(record_index, device_id, epoch);
        return resultFor(
            RegistryStatus::Applied,
            RegistrationState::Revoked,
            epoch,
            record_index
        );
    }

    RegistrationRecord &record = records_[record_index];
    if (epoch < record.epoch) {
        return resultFor(RegistryStatus::StaleEpoch, record.state, record.epoch, record_index);
    }
    if (record.tombstone && record.state == RegistrationState::Revoked && epoch == record.epoch) {
        return resultFor(
            RegistryStatus::DuplicateOperation,
            RegistrationState::Revoked,
            record.epoch,
            record_index
        );
    }

    // Revoke wins ties against every non-revoked state. A later registration
    // must use a strictly newer epoch before this tombstone can become pending.
    makeTombstone(record_index, device_id, epoch);
    return resultFor(
        RegistryStatus::Applied,
        RegistrationState::Revoked,
        epoch,
        record_index
    );
}

const RegistrationRecord *RegistrationRegistry::find(const DeviceId &device_id) const {
    const int index = findRecordIndex(device_id);
    return index < 0 ? nullptr : &records_[index];
}

const RegistrationRecord *RegistrationRegistry::recordAt(size_t index) const {
    if (index >= kRegistrationCapacity || !records_[index].occupied) return nullptr;
    return &records_[index];
}

size_t RegistrationRegistry::recordCount() const {
    return record_count_;
}

size_t RegistrationRegistry::requestCacheSize() const {
    return request_cache_count_;
}

} // namespace core
} // namespace rangelink
