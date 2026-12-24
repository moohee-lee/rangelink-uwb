#include "rangelink_production/role1_migration_frames.h"

#include <string.h>

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kFrameMagic[4] = {'R', '1', 'O', 'T'};

uint16_t readBe16(const uint8_t *input) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(input[0]) << 8U) |
        static_cast<uint16_t>(input[1]));
}

uint32_t readBe32(const uint8_t *input) {
    return (static_cast<uint32_t>(input[0]) << 24U) |
        (static_cast<uint32_t>(input[1]) << 16U) |
        (static_cast<uint32_t>(input[2]) << 8U) |
        static_cast<uint32_t>(input[3]);
}

void writeBe16(uint8_t *output, uint16_t value) {
    output[0] = static_cast<uint8_t>(value >> 8U);
    output[1] = static_cast<uint8_t>(value);
}

void writeBe32(uint8_t *output, uint32_t value) {
    output[0] = static_cast<uint8_t>(value >> 24U);
    output[1] = static_cast<uint8_t>(value >> 16U);
    output[2] = static_cast<uint8_t>(value >> 8U);
    output[3] = static_cast<uint8_t>(value);
}

bool validType(Role1MigrationFrameType type) {
    return type == Role1MigrationFrameType::ImageChunk ||
        type == Role1MigrationFrameType::Finish;
}

} // namespace

Role1MigrationFrameParser::Role1MigrationFrameParser()
    : header_{}, payload_{}, header_read_(0), payload_read_(0),
      payload_expected_(0), type_(Role1MigrationFrameType::ImageChunk),
      sequence_(0), ready_(false), faulted_(false) {}

Role1MigrationFrameParser::~Role1MigrationFrameParser() { clearBuffers(); }

void Role1MigrationFrameParser::clearBuffers() {
    memset(header_, 0, sizeof(header_));
    memset(payload_, 0, sizeof(payload_));
    header_read_ = 0;
    payload_read_ = 0;
    payload_expected_ = 0;
    type_ = Role1MigrationFrameType::ImageChunk;
    sequence_ = 0;
    ready_ = false;
}

void Role1MigrationFrameParser::reset() {
    clearBuffers();
    faulted_ = false;
}

bool Role1MigrationFrameParser::frameReady() const { return ready_; }

bool Role1MigrationFrameParser::empty() const {
    return !faulted_ && !ready_ && header_read_ == 0 && payload_read_ == 0 &&
        payload_expected_ == 0;
}

Role1MigrationFrameParseStatus Role1MigrationFrameParser::fail(
    Role1MigrationFrameParseStatus status
) {
    clearBuffers();
    faulted_ = true;
    return status;
}

Role1MigrationFrameParseStatus Role1MigrationFrameParser::parseHeader() {
    if (memcmp(header_, kFrameMagic, sizeof(kFrameMagic)) != 0 ||
        header_[4] != kRole1MigrationFrameProtocolVersion ||
        header_[6] != 0 || header_[7] != 0 || readBe16(header_ + 14) != 0) {
        return fail(Role1MigrationFrameParseStatus::ProtocolFault);
    }
    const uint8_t raw_type = header_[5];
    if (raw_type < static_cast<uint8_t>(Role1MigrationFrameType::ImageChunk) ||
        raw_type > static_cast<uint8_t>(Role1MigrationFrameType::Finish)) {
        return fail(Role1MigrationFrameParseStatus::ProtocolFault);
    }
    type_ = static_cast<Role1MigrationFrameType>(raw_type);
    sequence_ = readBe32(header_ + 8);
    payload_expected_ = readBe16(header_ + 12);
    if (payload_expected_ > kRole1MigrationMaximumChunkBytes) {
        return fail(Role1MigrationFrameParseStatus::SizeExceeded);
    }
    if ((type_ == Role1MigrationFrameType::ImageChunk &&
         payload_expected_ == 0) ||
        (type_ == Role1MigrationFrameType::Finish &&
         payload_expected_ != 0)) {
        return fail(Role1MigrationFrameParseStatus::ProtocolFault);
    }
    if (payload_expected_ == 0) {
        ready_ = true;
        return Role1MigrationFrameParseStatus::FrameReady;
    }
    return Role1MigrationFrameParseStatus::NeedMore;
}

Role1MigrationFrameParseStatus Role1MigrationFrameParser::feed(
    const uint8_t *input,
    size_t length,
    size_t &consumed,
    Role1MigrationFrameView &output
) {
    consumed = 0;
    memset(&output, 0, sizeof(output));
    if (input == nullptr || length == 0) {
        return Role1MigrationFrameParseStatus::InvalidArgument;
    }
    if (faulted_ || ready_) {
        return Role1MigrationFrameParseStatus::InvalidState;
    }

    if (header_read_ < sizeof(header_)) {
        const size_t remaining = sizeof(header_) - header_read_;
        const size_t copied = length < remaining ? length : remaining;
        memcpy(header_ + header_read_, input, copied);
        header_read_ += copied;
        consumed += copied;
        input += copied;
        length -= copied;
        if (header_read_ < sizeof(header_)) {
            return Role1MigrationFrameParseStatus::NeedMore;
        }
        const Role1MigrationFrameParseStatus header_status = parseHeader();
        if (header_status != Role1MigrationFrameParseStatus::NeedMore) {
            if (header_status == Role1MigrationFrameParseStatus::FrameReady) {
                output = {type_, sequence_, nullptr, 0};
            }
            return header_status;
        }
    }

    if (length != 0 && payload_read_ < payload_expected_) {
        const size_t remaining = payload_expected_ - payload_read_;
        const size_t copied = length < remaining ? length : remaining;
        memcpy(payload_ + payload_read_, input, copied);
        payload_read_ += copied;
        consumed += copied;
    }
    if (payload_read_ != payload_expected_) {
        return Role1MigrationFrameParseStatus::NeedMore;
    }
    ready_ = true;
    output = {type_, sequence_, payload_, payload_expected_};
    return Role1MigrationFrameParseStatus::FrameReady;
}

void Role1MigrationFrameParser::consumeFrame() {
    if (!ready_) {
        (void)fail(Role1MigrationFrameParseStatus::InvalidState);
        return;
    }
    clearBuffers();
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_MIGRATION_RUNTIME_STANDALONE)
bool Role1MigrationFrameParser::buffersZeroizedForTesting() const {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < sizeof(header_); ++index) {
        aggregate = static_cast<uint8_t>(aggregate | header_[index]);
    }
    for (size_t index = 0; index < sizeof(payload_); ++index) {
        aggregate = static_cast<uint8_t>(aggregate | payload_[index]);
    }
    return aggregate == 0;
}
#endif

bool encodeRole1MigrationFrameHeader(
    Role1MigrationFrameType type,
    uint32_t sequence,
    size_t payload_length,
    uint8_t output[kRole1MigrationFrameHeaderBytes]
) {
    if (output == nullptr || !validType(type) ||
        payload_length > kRole1MigrationMaximumChunkBytes ||
        (type == Role1MigrationFrameType::ImageChunk && payload_length == 0) ||
        (type == Role1MigrationFrameType::Finish && payload_length != 0)) {
        if (output != nullptr) {
            memset(output, 0, kRole1MigrationFrameHeaderBytes);
        }
        return false;
    }
    memset(output, 0, kRole1MigrationFrameHeaderBytes);
    memcpy(output, kFrameMagic, sizeof(kFrameMagic));
    output[4] = kRole1MigrationFrameProtocolVersion;
    output[5] = static_cast<uint8_t>(type);
    writeBe32(output + 8, sequence);
    writeBe16(output + 12, static_cast<uint16_t>(payload_length));
    return true;
}

} // namespace production
} // namespace rangelink
