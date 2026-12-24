#pragma once

#include <stddef.h>
#include <stdint.h>

#include "protocol_contract.hpp"
#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace production {

enum class WireStatus : uint8_t {
    Ok = 0,
    InProgress,
    Complete,
    Aborted,
    Timeout,
    TooShort,
    BadMagic,
    UnsupportedVersion,
    UnknownFlags,
    InvalidTransfer,
    NonContiguous,
    LengthMismatch,
    ResourceLimit,
    InvalidRecord,
};

struct FragmentHeader {
    uint8_t flags;
    uint32_t transfer_id;
    uint16_t offset;
    uint16_t total_length;
};

struct RecordHeader {
    uint8_t major;
    uint8_t minor;
    uint16_t message_type;
    uint16_t flags;
    core::RequestId request_id;
    uint64_t sequence;
    uint32_t body_length;
};

WireStatus parseFragmentHeader(
    const uint8_t *bytes,
    size_t length,
    FragmentHeader &output
);
WireStatus encodeFragmentHeader(const FragmentHeader &header, uint8_t output[12]);
WireStatus parseRecordHeader(
    const uint8_t *bytes,
    size_t length,
    RecordHeader &output,
    size_t &expected_record_length
);
WireStatus encodeRecordHeader(const RecordHeader &header, uint8_t output[36]);

// Reassembles into caller-owned storage. The protocol limit still applies
// even when the supplied buffer is larger.
class FragmentReassemblerView {
public:
    FragmentReassemblerView(uint8_t *buffer, size_t capacity);
    FragmentReassemblerView(const FragmentReassemblerView &) = delete;
    FragmentReassemblerView &operator=(const FragmentReassemblerView &) = delete;

    WireStatus accept(const uint8_t *fragment, size_t length, uint64_t now_ms);
    WireStatus tick(uint64_t now_ms);
    void reset();

    bool complete() const;
    const uint8_t *record() const;
    size_t recordLength() const;
    size_t receivedLength() const;

private:
    uint8_t *buffer_;
    size_t capacity_;
    bool active_;
    bool complete_;
    uint32_t transfer_id_;
    uint16_t total_length_;
    uint16_t received_length_;
    uint64_t last_fragment_ms_;
};

class FragmentReassembler {
public:
    FragmentReassembler() : buffer_{}, view_(buffer_, sizeof(buffer_)) {}
    WireStatus accept(const uint8_t *fragment, size_t length, uint64_t now_ms) {
        return view_.accept(fragment, length, now_ms);
    }
    WireStatus tick(uint64_t now_ms) { return view_.tick(now_ms); }
    void reset() { view_.reset(); }
    bool complete() const { return view_.complete(); }
    const uint8_t *record() const { return view_.record(); }
    size_t recordLength() const { return view_.recordLength(); }
    size_t receivedLength() const { return view_.receivedLength(); }

private:
    uint8_t buffer_[protocol::kMaxRecordBytes];
    FragmentReassemblerView view_;
};

class FragmentEmitter {
public:
    FragmentEmitter();

    WireStatus begin(
        const uint8_t *record,
        size_t record_length,
        uint32_t transfer_id,
        uint16_t att_mtu
    );
    WireStatus next(uint8_t *output, size_t capacity, size_t &output_length);
    void reset();
    bool active() const;

private:
    const uint8_t *record_;
    uint16_t record_length_;
    uint16_t offset_;
    uint16_t payload_capacity_;
    uint32_t transfer_id_;
};

} // namespace production
} // namespace rangelink
