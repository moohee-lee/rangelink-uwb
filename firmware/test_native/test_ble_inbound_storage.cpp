#include "test_support.h"

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/platform_ble.h"

using namespace rangelink::production;
using namespace test_support;

namespace {

struct RecordPool {
    alignas(FragmentReassembler) uint8_t blocks[2][sizeof(FragmentReassembler) + 64]{};
    bool used[2]{};
    size_t allocated[2]{};
    size_t limit = sizeof(blocks[0]);
    size_t attempts = 0;
    size_t live = 0;
    bool dirty_free = false;
    ProductionBleInboundRecord *reentrant = nullptr;
    bool reentrant_violation = false;

    void probeReentry() {
        if (reentrant == nullptr) return;
        reentrant->reset();
        if (reentrant->configure(callbacks()) != ProductionBleStorageStatus::Busy ||
            reentrant->accept(nullptr, 0, 0) != WireStatus::ResourceLimit ||
            reentrant->record() != nullptr || reentrant->complete()) reentrant_violation = true;
    }

    ProductionBleStorageCallbacks callbacks() {
        return {
            this,
            [](void *opaque, size_t length) -> void * {
                RecordPool &pool = *static_cast<RecordPool *>(opaque);
                pool.probeReentry();
                ++pool.attempts;
                if (length == 0 || length > pool.limit || length > sizeof(pool.blocks[0])) {
                    return nullptr;
                }
                for (size_t index = 0; index < 2; ++index) {
                    if (!pool.used[index]) {
                        pool.used[index] = true;
                        pool.allocated[index] = length;
                        ++pool.live;
                        memset(pool.blocks[index], 0xA5, sizeof(pool.blocks[index]));
                        return pool.blocks[index];
                    }
                }
                return nullptr;
            },
            nullptr, nullptr,
            [](void *, void *buffer, size_t length) {
                CryptoProvider::secureZero(buffer, length);
            },
            [](void *opaque, void *buffer) {
                RecordPool &pool = *static_cast<RecordPool *>(opaque);
                pool.probeReentry();
                for (size_t index = 0; index < 2; ++index) {
                    if (buffer != pool.blocks[index]) continue;
                    for (size_t offset = 0; offset < sizeof(pool.blocks[index]); ++offset) {
                        const uint8_t expected = offset < pool.allocated[index] ? 0 : 0xA5;
                        if (pool.blocks[index][offset] != expected) pool.dirty_free = true;
                    }
                    if (!pool.used[index]) pool.dirty_free = true;
                    pool.used[index] = false;
                    --pool.live;
                    return;
                }
                pool.dirty_free = true;
            },
        };
    }
};

} // namespace

bool testBleInboundStorageIsolationAndRelease() {
    RecordPool pool;
    uint8_t records[2][rangelink::protocol::kMaxRecordBytes];
    for (size_t index = 0; index < 2; ++index) {
        memset(records[index], static_cast<int>(0x41 + index), sizeof(records[index]));
        RecordHeader header = {};
        header.major = rangelink::protocol::kV2Major;
        header.minor = rangelink::protocol::kV2Minor;
        header.message_type = static_cast<uint16_t>(rangelink::protocol::MessageType::StatusQuery);
        header.flags = static_cast<uint16_t>(rangelink::protocol::RecordFlag::Encrypted);
        header.request_id = fixedValue<rangelink::core::RequestId>(static_cast<uint8_t>(index + 1));
        header.sequence = 1;
        header.body_length = sizeof(records[index]) - rangelink::protocol::kRecordHeaderBytes -
            rangelink::protocol::kAeadTagBytes;
        RL_CHECK_EQ(encodeRecordHeader(header, records[index]), WireStatus::Ok);
    }
    {
        ProductionBleInboundRecord links[2];
        FragmentEmitter emitters[2];
        for (size_t index = 0; index < 2; ++index) {
            RL_CHECK_EQ(links[index].configure(pool.callbacks()), ProductionBleStorageStatus::Ok);
            RL_CHECK_EQ(emitters[index].begin(records[index], sizeof(records[index]),
                                              static_cast<uint32_t>(index + 1), 247), WireStatus::Ok);
        }
        RL_CHECK_EQ(pool.live, 0U);
        uint8_t fragment[244];
        uint64_t now_ms = 1;
        while (emitters[0].active() || emitters[1].active()) {
            for (size_t index = 0; index < 2; ++index) {
                size_t length = 0;
                const WireStatus emitted = emitters[index].next(fragment, sizeof(fragment), length);
                RL_CHECK(emitted == WireStatus::InProgress || emitted == WireStatus::Complete);
                RL_CHECK_EQ(links[index].accept(fragment, length, now_ms++), emitted);
            }
        }
        RL_CHECK_EQ(pool.live, 2U);
        RL_CHECK(links[0].record() != links[1].record());
        for (size_t index = 0; index < 2; ++index) {
            RL_CHECK(links[index].complete());
            RL_CHECK_EQ(links[index].recordLength(), sizeof(records[index]));
            RL_CHECK(memcmp(links[index].record(), records[index], sizeof(records[index])) == 0);
        }

        ProductionBleInboundRecord retry;
        RL_CHECK_EQ(retry.configure(pool.callbacks()), ProductionBleStorageStatus::Ok);
        FragmentHeader header = {1U, 7U, 0, static_cast<uint16_t>(sizeof(records[0]))};
        RL_CHECK_EQ(encodeFragmentHeader(header, fragment), WireStatus::Ok);
        memcpy(fragment + 12, records[0], 20);
        RL_CHECK_EQ(retry.accept(fragment, 32, 100), WireStatus::ResourceLimit);
        RL_CHECK_EQ(retry.record(), nullptr);
        links[0].reset();
        RL_CHECK_EQ(pool.live, 1U);
        RL_CHECK_EQ(retry.accept(fragment, 32, 101), WireStatus::InProgress);
        RL_CHECK_EQ(retry.tick(101 + rangelink::protocol::kReassemblyTimeoutMs), WireStatus::Timeout);
        RL_CHECK_EQ(pool.live, 1U);
        RL_CHECK_EQ(retry.accept(fragment, 32, 5000), WireStatus::InProgress);
        header.flags = static_cast<uint8_t>(rangelink::protocol::FragmentFlag::Abort);
        RL_CHECK_EQ(encodeFragmentHeader(header, fragment), WireStatus::Ok);
        RL_CHECK_EQ(retry.accept(fragment, 12, 5001), WireStatus::Aborted);
        RL_CHECK_EQ(pool.live, 1U);
        fragment[0] = 0;
        RL_CHECK_EQ(retry.accept(fragment, 12, 5002), WireStatus::BadMagic);
        RL_CHECK_EQ(pool.live, 1U);
        RL_CHECK(memcmp(links[1].record(), records[1], sizeof(records[1])) == 0);
        // The remaining completed record is released by its owner's destructor.
    }
    RL_CHECK_EQ(pool.live, 0U);
    RL_CHECK(!pool.dirty_free);
    return true;
}

bool testBleInboundStorageSmallRecordsUnderHeapLimit() {
    RecordPool pool;
    // The real board can have less than 4 KiB of contiguous INTERNAL RAM
    // while another phone and the LAN bridge remain connected.
    pool.limit = 256;
    uint8_t records[2][72];
    memset(records[0], 0x37, sizeof(records[0]));
    memset(records[1], 0x91, sizeof(records[1]));
    {
        ProductionBleInboundRecord links[2];
        FragmentEmitter emitters[2];
        for (size_t index = 0; index < 2; ++index) {
            RL_CHECK_EQ(links[index].configure(pool.callbacks()), ProductionBleStorageStatus::Ok);
            RL_CHECK_EQ(emitters[index].begin(records[index], sizeof(records[index]),
                                              static_cast<uint32_t>(index + 1), 23), WireStatus::Ok);
        }
        uint8_t fragment[20];
        uint64_t now_ms = 1;
        while (emitters[0].active()) {
            for (size_t index = 0; index < 2; ++index) {
                size_t length = 0;
                const WireStatus emitted = emitters[index].next(fragment, sizeof(fragment), length);
                RL_CHECK(emitted == WireStatus::InProgress || emitted == WireStatus::Complete);
                RL_CHECK_EQ(links[index].accept(fragment, length, now_ms++), emitted);
            }
        }
        RL_CHECK_EQ(pool.live, 2U);
        RL_CHECK(links[0].record() != links[1].record());
        for (size_t index = 0; index < 2; ++index) {
            RL_CHECK_EQ(links[index].recordLength(), sizeof(records[index]));
            RL_CHECK(memcmp(links[index].record(), records[index], sizeof(records[index])) == 0);
        }
        links[0].reset();
        RL_CHECK_EQ(pool.live, 1U);
        // A later maximum-size transfer must request a fresh, larger block.
        FragmentHeader header = {1U, 3U, 0, rangelink::protocol::kMaxRecordBytes};
        RL_CHECK_EQ(encodeFragmentHeader(header, fragment), WireStatus::Ok);
        RL_CHECK_EQ(links[0].accept(fragment, 12, now_ms++), WireStatus::ResourceLimit);
        RL_CHECK_EQ(pool.live, 1U);
        pool.limit = sizeof(pool.blocks[0]);
        RL_CHECK_EQ(links[0].accept(fragment, 12, now_ms++), WireStatus::InProgress);
        RL_CHECK_EQ(links[0].tick(now_ms + rangelink::protocol::kReassemblyTimeoutMs), WireStatus::Timeout);
        RL_CHECK_EQ(pool.live, 1U);
        RL_CHECK(memcmp(links[1].record(), records[1], sizeof(records[1])) == 0);
    }
    RL_CHECK_EQ(pool.live, 0U);
    RL_CHECK(!pool.dirty_free);
    return true;
}

bool testBleInboundStorageRejectsInvalidBounds() {
    RecordPool pool;
    ProductionBleInboundRecord input;
    RL_CHECK_EQ(input.configure(pool.callbacks()), ProductionBleStorageStatus::Ok);
    pool.reentrant = &input;
    uint8_t fragment[100]{};
    const FragmentHeader invalid[] = {
        {0U, 1U, 0, 72}, {4U, 1U, 0, 72}, {5U, 1U, 0, 72},
        {1U, 0U, 0, 72}, {1U, 1U, 1, 72}, {1U, 1U, 0, 35},
        {1U, 1U, 0, rangelink::protocol::kMaxRecordBytes + 1},
    };
    for (const FragmentHeader &header : invalid) {
        RL_CHECK_EQ(encodeFragmentHeader(header, fragment), WireStatus::Ok);
        RL_CHECK_EQ(input.accept(fragment, 12, 1), WireStatus::InvalidTransfer);
    }
    RL_CHECK_EQ(pool.attempts, 0U);
    FragmentHeader header = {1U, 1U, 0, 72};
    RL_CHECK_EQ(encodeFragmentHeader(header, fragment), WireStatus::Ok);
    // A fragment cannot overflow its declared record, including its first write.
    RL_CHECK_EQ(input.accept(fragment, 85, 2), WireStatus::LengthMismatch);
    RL_CHECK_EQ(pool.live, 0U);
    RL_CHECK(!pool.dirty_free);
    RL_CHECK_EQ(input.accept(fragment, 32, 3), WireStatus::InProgress);
    header = {2U, 1U, 20, 73};
    RL_CHECK_EQ(encodeFragmentHeader(header, fragment), WireStatus::Ok);
    RL_CHECK_EQ(input.accept(fragment, 65, 4), WireStatus::InvalidTransfer);
    RL_CHECK_EQ(pool.live, 0U);
    RL_CHECK(!pool.dirty_free);

    uint8_t bounded[74];
    memset(bounded, 0xA5, sizeof(bounded));
    FragmentReassemblerView view(bounded + 1, 72);
    header = {3U, 2U, 0, 73};
    RL_CHECK_EQ(encodeFragmentHeader(header, fragment), WireStatus::Ok);
    RL_CHECK_EQ(view.accept(fragment, 85, 5), WireStatus::ResourceLimit);
    header.total_length = 72;
    RL_CHECK_EQ(encodeFragmentHeader(header, fragment), WireStatus::Ok);
    memset(fragment + 12, 0x69, 72);
    RL_CHECK_EQ(view.accept(fragment, 84, 6), WireStatus::Complete);
    RL_CHECK(memcmp(view.record(), fragment + 12, 72) == 0);
    view.reset();
    for (size_t index = 1; index < 73; ++index) RL_CHECK_EQ(bounded[index], 0U);
    RL_CHECK_EQ(bounded[0], 0xA5);
    RL_CHECK_EQ(bounded[73], 0xA5);
    FragmentReassemblerView missing(nullptr, 72);
    RL_CHECK_EQ(missing.accept(fragment, 84, 7), WireStatus::ResourceLimit);
    RL_CHECK(!pool.reentrant_violation);
    return true;
}
