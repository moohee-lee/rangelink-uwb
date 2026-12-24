#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

constexpr uint8_t kRole1MigrationFrameProtocolVersion = 1;
constexpr size_t kRole1MigrationFrameHeaderBytes = 16;
constexpr size_t kRole1MigrationMaximumChunkBytes = 2048;

enum class Role1MigrationFrameType : uint8_t {
    ImageChunk = 1,
    Finish = 2,
};

enum class Role1MigrationFrameParseStatus : uint8_t {
    NeedMore = 0,
    FrameReady,
    InvalidArgument,
    InvalidState,
    ProtocolFault,
    SizeExceeded,
};

struct Role1MigrationFrameView {
    Role1MigrationFrameType type;
    uint32_t sequence;
    const uint8_t *payload;
    size_t payload_length;
};

// Incremental, allocation-free parser for the binary stream that follows the
// authenticated JSON open command.  A returned view remains valid only until
// consumeFrame() or reset().  Finish is the sole zero-length frame.
class Role1MigrationFrameParser final {
public:
    Role1MigrationFrameParser();
    ~Role1MigrationFrameParser();
    Role1MigrationFrameParser(const Role1MigrationFrameParser &) = delete;
    Role1MigrationFrameParser &operator=(
        const Role1MigrationFrameParser &) = delete;

    Role1MigrationFrameParseStatus feed(
        const uint8_t *input,
        size_t length,
        size_t &consumed,
        Role1MigrationFrameView &output
    );
    void consumeFrame();
    void reset();
    bool frameReady() const;
    bool empty() const;

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_MIGRATION_RUNTIME_STANDALONE)
    bool buffersZeroizedForTesting() const;
#endif

private:
    Role1MigrationFrameParseStatus parseHeader();
    Role1MigrationFrameParseStatus fail(
        Role1MigrationFrameParseStatus status
    );
    void clearBuffers();

    uint8_t header_[kRole1MigrationFrameHeaderBytes];
    uint8_t payload_[kRole1MigrationMaximumChunkBytes];
    size_t header_read_;
    size_t payload_read_;
    size_t payload_expected_;
    Role1MigrationFrameType type_;
    uint32_t sequence_;
    bool ready_;
    bool faulted_;
};

// Client/test helper.  The image offset is intentionally not accepted from the
// network: the runtime derives it exclusively from bytes already committed to
// the sequential installer.
bool encodeRole1MigrationFrameHeader(
    Role1MigrationFrameType type,
    uint32_t sequence,
    size_t payload_length,
    uint8_t output[kRole1MigrationFrameHeaderBytes]
);

} // namespace production
} // namespace rangelink
