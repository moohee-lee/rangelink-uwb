#include "rangelink_production/wire.h"

#include <string.h>

#include "rangelink_production/byte_order.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kKnownFragmentFlags =
    static_cast<uint8_t>(protocol::FragmentFlag::Start) |
    static_cast<uint8_t>(protocol::FragmentFlag::End) |
    static_cast<uint8_t>(protocol::FragmentFlag::Abort);
constexpr uint16_t kKnownRecordFlags =
    static_cast<uint16_t>(protocol::RecordFlag::Encrypted) |
    static_cast<uint16_t>(protocol::RecordFlag::Response) |
    static_cast<uint16_t>(protocol::RecordFlag::Error);

bool magicMatches(const uint8_t *bytes) {
    return readBe16(bytes) == protocol::kWireMagic;
}

} // namespace

WireStatus parseFragmentHeader(
    const uint8_t *bytes,
    size_t length,
    FragmentHeader &output
) {
    if (bytes == nullptr || length < protocol::kFragmentHeaderBytes) {
        return WireStatus::TooShort;
    }
    if (!magicMatches(bytes)) return WireStatus::BadMagic;
    if (bytes[2] != protocol::kV2Major) return WireStatus::UnsupportedVersion;
    if ((bytes[3] & static_cast<uint8_t>(~kKnownFragmentFlags)) != 0) {
        return WireStatus::UnknownFlags;
    }
    output.flags = bytes[3];
    output.transfer_id = readBe32(bytes + 4);
    output.offset = readBe16(bytes + 8);
    output.total_length = readBe16(bytes + 10);
    return WireStatus::Ok;
}

WireStatus encodeFragmentHeader(const FragmentHeader &header, uint8_t output[12]) {
    if (output == nullptr) return WireStatus::TooShort;
    if ((header.flags & static_cast<uint8_t>(~kKnownFragmentFlags)) != 0) {
        return WireStatus::UnknownFlags;
    }
    writeBe16(output, protocol::kWireMagic);
    output[2] = protocol::kV2Major;
    output[3] = header.flags;
    writeBe32(output + 4, header.transfer_id);
    writeBe16(output + 8, header.offset);
    writeBe16(output + 10, header.total_length);
    return WireStatus::Ok;
}

WireStatus parseRecordHeader(
    const uint8_t *bytes,
    size_t length,
    RecordHeader &output,
    size_t &expected_record_length
) {
    expected_record_length = 0;
    if (bytes == nullptr || length < protocol::kRecordHeaderBytes) {
        return WireStatus::TooShort;
    }
    if (!magicMatches(bytes)) return WireStatus::BadMagic;
    output.major = bytes[2];
    output.minor = bytes[3];
    if (output.major != protocol::kV2Major || output.minor > protocol::kV2Minor) {
        return WireStatus::UnsupportedVersion;
    }
    output.message_type = readBe16(bytes + 4);
    output.flags = readBe16(bytes + 6);
    if ((output.flags & static_cast<uint16_t>(~kKnownRecordFlags)) != 0) {
        return WireStatus::UnknownFlags;
    }
    memcpy(output.request_id.bytes, bytes + 8, sizeof(output.request_id.bytes));
    output.sequence = readBe64(bytes + 24);
    output.body_length = readBe32(bytes + 32);
    if (output.body_length > protocol::kMaxBodyBytes) return WireStatus::ResourceLimit;

    const bool encrypted =
        (output.flags & static_cast<uint16_t>(protocol::RecordFlag::Encrypted)) != 0;
    const size_t trailer = encrypted ? protocol::kAeadTagBytes : 0U;
    expected_record_length = protocol::kRecordHeaderBytes +
        static_cast<size_t>(output.body_length) + trailer;
    if (expected_record_length > protocol::kMaxRecordBytes) {
        expected_record_length = 0;
        return WireStatus::ResourceLimit;
    }
    if (length != expected_record_length) return WireStatus::LengthMismatch;
    if ((encrypted && output.sequence == 0) || (!encrypted && output.sequence != 0)) {
        return WireStatus::InvalidRecord;
    }
    return WireStatus::Ok;
}

WireStatus encodeRecordHeader(const RecordHeader &header, uint8_t output[36]) {
    if (output == nullptr) return WireStatus::TooShort;
    if (header.major != protocol::kV2Major || header.minor > protocol::kV2Minor) {
        return WireStatus::UnsupportedVersion;
    }
    if ((header.flags & static_cast<uint16_t>(~kKnownRecordFlags)) != 0) {
        return WireStatus::UnknownFlags;
    }
    if (header.body_length > protocol::kMaxBodyBytes) return WireStatus::ResourceLimit;
    const bool encrypted =
        (header.flags & static_cast<uint16_t>(protocol::RecordFlag::Encrypted)) != 0;
    if ((encrypted && header.sequence == 0) || (!encrypted && header.sequence != 0)) {
        return WireStatus::InvalidRecord;
    }
    writeBe16(output, protocol::kWireMagic);
    output[2] = header.major;
    output[3] = header.minor;
    writeBe16(output + 4, header.message_type);
    writeBe16(output + 6, header.flags);
    memcpy(output + 8, header.request_id.bytes, sizeof(header.request_id.bytes));
    writeBe64(output + 24, header.sequence);
    writeBe32(output + 32, header.body_length);
    return WireStatus::Ok;
}

FragmentReassemblerView::FragmentReassemblerView(uint8_t *buffer, size_t capacity)
    : buffer_(buffer),
      capacity_(buffer != nullptr ? capacity : 0),
      active_(false),
      complete_(false),
      transfer_id_(0),
      total_length_(0),
      received_length_(0),
      last_fragment_ms_(0) {
    reset();
}

void FragmentReassemblerView::reset() {
    volatile uint8_t *cursor = buffer_;
    for (size_t index = 0; index < capacity_; ++index) cursor[index] = 0;
    active_ = false;
    complete_ = false;
    transfer_id_ = 0;
    total_length_ = 0;
    received_length_ = 0;
    last_fragment_ms_ = 0;
}

WireStatus FragmentReassemblerView::tick(uint64_t now_ms) {
    if (!active_ || complete_) return WireStatus::Ok;
    if (now_ms < last_fragment_ms_ ||
        now_ms - last_fragment_ms_ >= protocol::kReassemblyTimeoutMs) {
        reset();
        return WireStatus::Timeout;
    }
    return WireStatus::InProgress;
}

WireStatus FragmentReassemblerView::accept(
    const uint8_t *fragment,
    size_t length,
    uint64_t now_ms
) {
    if (active_ && !complete_) {
        const WireStatus timeout_status = tick(now_ms);
        if (timeout_status == WireStatus::Timeout) return timeout_status;
    }

    FragmentHeader header = {};
    const WireStatus parsed = parseFragmentHeader(fragment, length, header);
    if (parsed != WireStatus::Ok) return parsed;

    const bool start =
        (header.flags & static_cast<uint8_t>(protocol::FragmentFlag::Start)) != 0;
    const bool end =
        (header.flags & static_cast<uint8_t>(protocol::FragmentFlag::End)) != 0;
    const bool abort =
        (header.flags & static_cast<uint8_t>(protocol::FragmentFlag::Abort)) != 0;
    if (abort) {
        if (start || end || !active_ || header.transfer_id != transfer_id_) {
            return WireStatus::InvalidTransfer;
        }
        reset();
        return WireStatus::Aborted;
    }

    const size_t payload_length = length - protocol::kFragmentHeaderBytes;
    if (start) {
        if (active_ || header.offset != 0 || header.transfer_id == 0 ||
            header.total_length < protocol::kRecordHeaderBytes ||
            header.total_length > protocol::kMaxRecordBytes) {
            return WireStatus::InvalidTransfer;
        }
        if (header.total_length > capacity_) return WireStatus::ResourceLimit;
        active_ = true;
        complete_ = false;
        transfer_id_ = header.transfer_id;
        total_length_ = header.total_length;
        received_length_ = 0;
    } else if (!active_ || complete_ || header.transfer_id != transfer_id_ ||
               header.total_length != total_length_) {
        return WireStatus::InvalidTransfer;
    }

    if (header.offset != received_length_) return WireStatus::NonContiguous;
    if (!rangesOverlap(header.offset, payload_length, total_length_)) {
        reset();
        return WireStatus::LengthMismatch;
    }
    if (payload_length != 0) {
        memcpy(buffer_ + header.offset, fragment + protocol::kFragmentHeaderBytes, payload_length);
    }
    received_length_ = static_cast<uint16_t>(received_length_ + payload_length);
    last_fragment_ms_ = now_ms;

    if (end) {
        if (received_length_ != total_length_) {
            reset();
            return WireStatus::LengthMismatch;
        }
        complete_ = true;
        return WireStatus::Complete;
    }
    if (received_length_ == total_length_) {
        reset();
        return WireStatus::LengthMismatch;
    }
    return WireStatus::InProgress;
}

bool FragmentReassemblerView::complete() const {
    return complete_;
}

const uint8_t *FragmentReassemblerView::record() const {
    return complete_ ? buffer_ : nullptr;
}

size_t FragmentReassemblerView::recordLength() const {
    return complete_ ? total_length_ : 0U;
}

size_t FragmentReassemblerView::receivedLength() const {
    return received_length_;
}

FragmentEmitter::FragmentEmitter()
    : record_(nullptr), record_length_(0), offset_(0), payload_capacity_(0),
      transfer_id_(0) {}

void FragmentEmitter::reset() {
    record_ = nullptr;
    record_length_ = 0;
    offset_ = 0;
    payload_capacity_ = 0;
    transfer_id_ = 0;
}

WireStatus FragmentEmitter::begin(
    const uint8_t *record,
    size_t record_length,
    uint32_t transfer_id,
    uint16_t att_mtu
) {
    reset();
    if (record == nullptr || record_length < protocol::kRecordHeaderBytes ||
        record_length > protocol::kMaxRecordBytes || transfer_id == 0 ||
        att_mtu < protocol::kMinimumAttMtu) return WireStatus::InvalidTransfer;
    const size_t payload_capacity = static_cast<size_t>(att_mtu) - 3U -
        protocol::kFragmentHeaderBytes;
    if (payload_capacity == 0 || payload_capacity > UINT16_MAX) {
        return WireStatus::ResourceLimit;
    }
    record_ = record;
    record_length_ = static_cast<uint16_t>(record_length);
    payload_capacity_ = static_cast<uint16_t>(payload_capacity);
    transfer_id_ = transfer_id;
    return WireStatus::Ok;
}

WireStatus FragmentEmitter::next(
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    output_length = 0;
    if (!active() || output == nullptr) return WireStatus::InvalidTransfer;
    const size_t remaining = static_cast<size_t>(record_length_ - offset_);
    const size_t payload_length = remaining < payload_capacity_
        ? remaining : payload_capacity_;
    if (capacity < protocol::kFragmentHeaderBytes + payload_length) {
        return WireStatus::ResourceLimit;
    }
    FragmentHeader header = {};
    header.flags = 0;
    if (offset_ == 0) {
        header.flags = static_cast<uint8_t>(protocol::FragmentFlag::Start);
    }
    if (payload_length == remaining) {
        header.flags = static_cast<uint8_t>(
            header.flags | static_cast<uint8_t>(protocol::FragmentFlag::End)
        );
    }
    header.transfer_id = transfer_id_;
    header.offset = offset_;
    header.total_length = record_length_;
    const WireStatus encoded = encodeFragmentHeader(header, output);
    if (encoded != WireStatus::Ok) return encoded;
    memcpy(output + protocol::kFragmentHeaderBytes, record_ + offset_, payload_length);
    output_length = protocol::kFragmentHeaderBytes + payload_length;
    offset_ = static_cast<uint16_t>(offset_ + payload_length);
    if (offset_ == record_length_) {
        reset();
        return WireStatus::Complete;
    }
    return WireStatus::InProgress;
}

bool FragmentEmitter::active() const {
    return record_ != nullptr && offset_ < record_length_ &&
        payload_capacity_ != 0 && transfer_id_ != 0;
}

} // namespace production
} // namespace rangelink
