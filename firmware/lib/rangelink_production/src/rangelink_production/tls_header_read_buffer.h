#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace rangelink {
namespace production {

// ESP-IDF's dynamic RX allocator peeks the five-byte TLS header into a local
// array. A short positive BIO read followed by WANT_READ leaves in_left set
// but loses that array between polls. Retain small reads here and deliver
// them atomically; larger record bodies already have durable SDK storage.
class TlsHeaderReadBuffer final {
public:
    void reset() {
        memset(bytes_, 0, sizeof(bytes_));
        used_ = 0;
        requested_ = 0;
    }

    template <typename Receive>
    int receive(Receive receive_socket, uint8_t *output, size_t length,
                int want_read, int invalid_state) {
        if (length == 0) return 0;
        if (output == nullptr || (requested_ != 0 && requested_ != length)) {
            reset();
            return invalid_state;
        }
        if (length > sizeof(bytes_)) return receive_socket(output, length);
        requested_ = static_cast<uint8_t>(length);
        const size_t remaining = length - used_;
        const int received = receive_socket(bytes_ + used_, remaining);
        if (received <= 0) {
            if (received != want_read) reset();
            return received;
        }
        if (static_cast<size_t>(received) > remaining) {
            reset();
            return invalid_state;
        }
        used_ += static_cast<uint8_t>(received);
        if (used_ != length) return want_read;
        memcpy(output, bytes_, length);
        reset();
        return static_cast<int>(length);
    }

private:
    uint8_t bytes_[5] = {};
    uint8_t used_ = 0;
    uint8_t requested_ = 0;
};

} // namespace production
} // namespace rangelink
