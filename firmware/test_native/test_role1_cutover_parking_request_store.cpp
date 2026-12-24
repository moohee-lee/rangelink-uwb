#include "test_support.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/ota_transaction_contract.h"
#include "rangelink_production/role1_cutover_parking_request_store.h"
#include "rangelink_production/state_capsule_v5.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

class RequestBlobs final : public Role1CutoverParkingRequestBlobStore {
public:
    RequestBlobs()
        : images{}, lengths{}, read_fail{false, false}, writes(0) {}

    bool readRole1CutoverParkingRequestSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || read_fail[slot] ||
            lengths[slot] > capacity) {
            return false;
        }
        if (lengths[slot] != 0) {
            memcpy(output, images[slot], lengths[slot]);
        }
        length = lengths[slot];
        return true;
    }

    bool writeRole1CutoverParkingRequestSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++writes;
        if (slot > 1U || input == nullptr || length != sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kRole1CutoverParkingRequestEncodedBytes];
    size_t lengths[2];
    bool read_fail[2];
    size_t writes;
};

class FreshBackend final : public Role1CutoverParkingFreshCommitBackend {
public:
    FreshBackend()
        : durable{}, durable_lengths{}, staged{}, staged_length(0),
          staged_slot(0), open(false), pending(false),
          commit_durable(true), commit_reports_success(true),
          fail_next_open(false), same_handle_read(false), opens(0),
          closes(0), commits(0) {}

    bool freshOpen() override {
        close();
        ++opens;
        if (fail_next_open) {
            fail_next_open = false;
            return false;
        }
        open = true;
        return true;
    }

    void close() override {
        if (open || pending) ++closes;
        open = false;
        pending = false;
        staged_length = 0;
        memset(staged, 0, sizeof(staged));
    }

    bool ready() const override { return open; }

    bool read(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (!open || slot > 1U || output == nullptr ||
            durable_lengths[slot] > capacity) {
            return false;
        }
        if (pending) same_handle_read = true;
        memcpy(output, durable[slot], durable_lengths[slot]);
        length = durable_lengths[slot];
        return true;
    }

    bool stage(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (!open || pending || slot > 1U || input == nullptr ||
            length != sizeof(staged)) {
            return false;
        }
        memcpy(staged, input, length);
        staged_length = length;
        staged_slot = slot;
        pending = true;
        return true;
    }

    bool commit() override {
        ++commits;
        if (!open || !pending) return false;
        if (commit_durable) {
            memcpy(durable[staged_slot], staged, staged_length);
            durable_lengths[staged_slot] = staged_length;
        }
        return commit_reports_success;
    }

    uint8_t durable[2][kRole1CutoverParkingRequestEncodedBytes];
    size_t durable_lengths[2];
    uint8_t staged[kRole1CutoverParkingRequestEncodedBytes];
    size_t staged_length;
    uint8_t staged_slot;
    bool open;
    bool pending;
    bool commit_durable;
    bool commit_reports_success;
    bool fail_next_open;
    bool same_handle_read;
    size_t opens;
    size_t closes;
    size_t commits;
};

uint32_t requestTestCrc32(const uint8_t *bytes, size_t length) {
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

bool makeRequest(Role1CutoverParkingRequestRecord &record) {
    record = {};
    record.generation = 1;
    record.board_epoch = 19;
    record.board_id = fixedValue<FixedBytes<16>>(0x11);
    record.pairing_credential_id = fixedValue<FixedBytes<16>>(0x31);
    record.credential_key_id = 7;
    record.credential_generation = 23;
    record.credential_epoch = 29;
    record.campaign_operation_id = fixedValue<RequestId>(0x51);

    OtaManifestV2 manifest = {};
    memcpy(manifest.product_id.bytes, kRangeLinkOtaProductId,
           sizeof(manifest.product_id.bytes));
    manifest.software_version = 41;
    manifest.secure_version = 5;
    manifest.target_partition = OtaPartition::Ota0;
    manifest.production_profile = true;
    manifest.image_role = OtaImageRole::V5Operational;
    manifest.target_partition_address = kCanonicalOta0Address;
    manifest.target_partition_size = kCanonicalOtaPartitionBytes;
    manifest.image_size = 4096;
    manifest.verified_image_length = manifest.image_size;
    memset(manifest.image_digest, 0x61, sizeof(manifest.image_digest));
    manifest.reader_abi = kRangeLinkOtaReaderAbi;
    manifest.writer_schema = kOtaV5StateSchemaVersion;
    manifest.readable_schema_mask =
        otaReadableSchemaBit(kPersistentSchemaVersionV4) |
        otaReadableSchemaBit(kOtaV5StateSchemaVersion);
    manifest.journal_abi = kRangeLinkOtaJournalAbi;
    manifest.authority_abi = kRangeLinkMigrationAuthorityAbi;
    manifest.feature_mask = kV5Phase2FeatureMask;
    memset(manifest.signature, 0x71, sizeof(manifest.signature));
    const bool encoded = encodeOtaManifestV2(
            manifest, record.signed_operational_manifest) == OtaStatus::Ok;
    CryptoProvider::secureZero(&manifest, sizeof(manifest));
    return encoded;
}

bool encodeRequest(
    const Role1CutoverParkingRequestRecord &record,
    uint8_t output[kRole1CutoverParkingRequestEncodedBytes]
) {
    return encodeRole1CutoverParkingRequest(record, output) ==
        Role1CutoverParkingRequestStatus::Ok;
}

bool uncertainPeerNeverRepairs(
    Role1CutoverParkingRequestStatus forced_status
) {
    Role1CutoverParkingRequestRecord expected = {};
    RL_CHECK(makeRequest(expected));
    RequestBlobs blobs;
    RL_CHECK(encodeRequest(expected, blobs.images[0]));
    RL_CHECK(encodeRequest(expected, blobs.images[1]));
    blobs.lengths[0] = sizeof(blobs.images[0]);
    blobs.lengths[1] = sizeof(blobs.images[1]);
    AtomicRole1CutoverParkingRequestStore store;
    store.forceInspectionFailureForTesting(1, forced_status);
    Role1CutoverParkingRequestRecord loaded = {};
    RL_CHECK_EQ(store.load(blobs, loaded),
                Role1CutoverParkingRequestStatus::Quarantined);
    RL_CHECK(store.quarantined());
    RL_CHECK_EQ(blobs.writes, 0U);
    return true;
}

} // namespace

bool testRole1CutoverParkingRequestStore() {
    Role1CutoverParkingRequestRecord request = {};
    RL_CHECK(makeRequest(request));

    RequestBlobs blobs;
    AtomicRole1CutoverParkingRequestStore store;
    Role1CutoverParkingRequestRecord loaded = {};
    RL_CHECK_EQ(store.stageExact(blobs, request, loaded),
                Role1CutoverParkingRequestStatus::Ok);
    RL_CHECK(role1CutoverParkingRequestsEqual(request, loaded));
    RL_CHECK_EQ(blobs.writes, 2U);

    const size_t writes_after_stage = blobs.writes;
    RL_CHECK_EQ(store.stageExact(blobs, request, loaded),
                Role1CutoverParkingRequestStatus::AlreadyStaged);
    RL_CHECK_EQ(blobs.writes, writes_after_stage);
    Role1CutoverParkingRequestRecord conflicting = request;
    conflicting.campaign_operation_id.bytes[0] ^= 1U;
    RL_CHECK_EQ(store.stageExact(blobs, conflicting, loaded),
                Role1CutoverParkingRequestStatus::IdempotencyConflict);
    RL_CHECK_EQ(blobs.writes, writes_after_stage);

    // An unambiguous empty/torn peer is the only class load may repair.
    RequestBlobs torn;
    memcpy(torn.images[0], blobs.images[0], sizeof(torn.images[0]));
    torn.lengths[0] = sizeof(torn.images[0]);
    AtomicRole1CutoverParkingRequestStore repair;
    RL_CHECK_EQ(repair.load(torn, loaded),
                Role1CutoverParkingRequestStatus::Ok);
    RL_CHECK_EQ(torn.writes, 1U);
    RL_CHECK_EQ(torn.lengths[1], sizeof(torn.images[1]));
    RL_CHECK(memcmp(torn.images[0], torn.images[1],
                    sizeof(torn.images[0])) == 0);

    // A CRC-valid future schema beside a valid current record is uncertainty,
    // not a torn slot.  The current image must not overwrite it.
    RequestBlobs future;
    memcpy(future.images, blobs.images, sizeof(future.images));
    future.lengths[0] = sizeof(future.images[0]);
    future.lengths[1] = sizeof(future.images[1]);
    writeBe16(future.images[1] + 8,
              kRole1CutoverParkingRequestSchemaVersion + 1U);
    writeBe32(future.images[1] + 332,
              requestTestCrc32(future.images[1], 332));
    AtomicRole1CutoverParkingRequestStore future_store;
    RL_CHECK_EQ(future_store.load(future, loaded),
                Role1CutoverParkingRequestStatus::Quarantined);
    RL_CHECK(future_store.quarantined());
    RL_CHECK_EQ(future.writes, 0U);

    RequestBlobs io;
    memcpy(io.images, blobs.images, sizeof(io.images));
    io.lengths[0] = sizeof(io.images[0]);
    io.lengths[1] = sizeof(io.images[1]);
    io.read_fail[1] = true;
    AtomicRole1CutoverParkingRequestStore io_store;
    RL_CHECK_EQ(io_store.load(io, loaded),
                Role1CutoverParkingRequestStatus::Quarantined);
    RL_CHECK(io_store.quarantined());
    RL_CHECK_EQ(io.writes, 0U);

    RL_CHECK(uncertainPeerNeverRepairs(
        Role1CutoverParkingRequestStatus::HashFailure));
    RL_CHECK(uncertainPeerNeverRepairs(
        Role1CutoverParkingRequestStatus::ResourceLimit));

    // Durable success is read back only through a newly opened handle.
    uint8_t encoded[kRole1CutoverParkingRequestEncodedBytes] = {};
    RL_CHECK(encodeRequest(request, encoded));
    FreshBackend fresh_backend;
    FreshCommitRole1CutoverParkingRequestBlobStore fresh(fresh_backend);
    RL_CHECK(fresh.begin());
    RL_CHECK(fresh.writeRole1CutoverParkingRequestSlot(
        0, encoded, sizeof(encoded)));
    RL_CHECK_EQ(fresh.lastWriteStatus(),
                Role1CutoverParkingFreshCommitStatus::DurableCommit);
    uint8_t readback[kRole1CutoverParkingRequestEncodedBytes] = {};
    size_t readback_length = 0;
    RL_CHECK(fresh.readRole1CutoverParkingRequestSlot(
        0, readback, sizeof(readback), readback_length));
    RL_CHECK_EQ(readback_length, sizeof(readback));
    RL_CHECK(memcmp(encoded, readback, sizeof(encoded)) == 0);
    RL_CHECK(!fresh_backend.same_handle_read);
    RL_CHECK(fresh_backend.opens >= 2U);

    // commit-then-error is uncertain at the write API.  A later exact load on
    // the fresh handle discovers the durable slot and repairs its empty peer.
    FreshBackend commit_then_error_backend;
    FreshCommitRole1CutoverParkingRequestBlobStore commit_then_error(
        commit_then_error_backend);
    RL_CHECK(commit_then_error.begin());
    commit_then_error_backend.commit_durable = true;
    commit_then_error_backend.commit_reports_success = false;
    AtomicRole1CutoverParkingRequestStore uncertain_store;
    RL_CHECK_EQ(uncertain_store.stageExact(
                    commit_then_error, request, loaded),
                Role1CutoverParkingRequestStatus::IoFailure);
    RL_CHECK_EQ(commit_then_error.lastWriteStatus(),
                Role1CutoverParkingFreshCommitStatus::CommitUncertain);
    commit_then_error_backend.commit_reports_success = true;
    RL_CHECK_EQ(uncertain_store.load(commit_then_error, loaded),
                Role1CutoverParkingRequestStatus::Ok);
    RL_CHECK(role1CutoverParkingRequestsEqual(request, loaded));
    RL_CHECK(!commit_then_error_backend.same_handle_read);

    // A non-durable commit failure remains Empty after the fresh reopen.
    FreshBackend rejected_backend;
    FreshCommitRole1CutoverParkingRequestBlobStore rejected(rejected_backend);
    RL_CHECK(rejected.begin());
    rejected_backend.commit_durable = false;
    rejected_backend.commit_reports_success = false;
    RL_CHECK(!rejected.writeRole1CutoverParkingRequestSlot(
        0, encoded, sizeof(encoded)));
    RL_CHECK_EQ(rejected.lastWriteStatus(),
                Role1CutoverParkingFreshCommitStatus::CommitUncertain);
    readback_length = 99;
    RL_CHECK(rejected.readRole1CutoverParkingRequestSlot(
        0, readback, sizeof(readback), readback_length));
    RL_CHECK_EQ(readback_length, 0U);
    RL_CHECK(!rejected_backend.same_handle_read);

    // Reopen failure is distinct and cannot be read through until a later
    // fresh begin (the next-boot model) re-establishes the authority.
    FreshBackend reopen_backend;
    FreshCommitRole1CutoverParkingRequestBlobStore reopen(reopen_backend);
    RL_CHECK(reopen.begin());
    reopen_backend.fail_next_open = true;
    RL_CHECK(!reopen.writeRole1CutoverParkingRequestSlot(
        0, encoded, sizeof(encoded)));
    RL_CHECK_EQ(reopen.lastWriteStatus(),
                Role1CutoverParkingFreshCommitStatus::ReopenFailure);
    RL_CHECK(!reopen.ready());
    readback_length = 99;
    RL_CHECK(!reopen.readRole1CutoverParkingRequestSlot(
        0, readback, sizeof(readback), readback_length));
    RL_CHECK_EQ(readback_length, 0U);
    RL_CHECK(reopen.begin());
    RL_CHECK(reopen.readRole1CutoverParkingRequestSlot(
        0, readback, sizeof(readback), readback_length));
    RL_CHECK_EQ(readback_length, sizeof(readback));
    RL_CHECK(memcmp(encoded, readback, sizeof(encoded)) == 0);
    RL_CHECK(!reopen_backend.same_handle_read);
    return true;
}

#if defined(RANGELINK_CUTOVER_REQUEST_STORE_STANDALONE)
int main() { return testRole1CutoverParkingRequestStore() ? 0 : 1; }
#endif
