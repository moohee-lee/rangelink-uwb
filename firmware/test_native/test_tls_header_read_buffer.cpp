#include "test_support.h"
#include "rangelink_production/tls_header_read_buffer.h"
#include <initializer_list>

using rangelink::production::TlsHeaderReadBuffer;

bool testTlsHeaderReadBufferPreservesEveryFragmentation() {
    constexpr int want = -0x6900;
    constexpr int invalid = -0x004c;
    const uint8_t wire[] = {23, 3, 3, 0, 29};
    // Every partition of a five-byte header, with a nonblocking empty poll
    // between fragments and a fresh caller stack buffer on every invocation.
    for (unsigned boundaries = 0; boundaries < 16; ++boundaries) {
        TlsHeaderReadBuffer buffer;
        size_t offset = 0;
        bool empty = false;
        bool complete = false;
        for (unsigned poll = 0; poll < 16 && !complete; ++poll) {
            uint8_t output[5];
            memset(output, 0xcc, sizeof(output));
            const int result = buffer.receive([&](uint8_t *target, size_t capacity) {
                if (empty) { empty = false; return want; }
                size_t end = offset + 1;
                while (end < sizeof(wire) && !(boundaries & (1U << (end - 1)))) ++end;
                const size_t count = end - offset;
                if (count > capacity) return invalid;
                memcpy(target, wire + offset, count);
                offset = end;
                empty = true;
                return static_cast<int>(count);
            }, output, sizeof(output), want, invalid);
            if (result == want) {
                for (uint8_t value : output) RL_CHECK_EQ(value, 0xcc);
            } else {
                RL_CHECK_EQ(result, 5);
                RL_CHECK(memcmp(output, wire, sizeof(wire)) == 0);
                complete = true;
            }
        }
        RL_CHECK(complete);
    }
    return true;
}

bool testTlsHeaderReadBufferEofErrorResetAndBodyReads() {
    constexpr int want = -0x6900;
    constexpr int invalid = -0x004c;
    TlsHeaderReadBuffer buffer;
    uint8_t output[8] = {};
    auto fragment = [](uint8_t *target, size_t) {
        target[0] = 23; target[1] = 3; return 2;
    };
    for (int terminal : {0, -0x0050, -0x004c}) {
        RL_CHECK_EQ(buffer.receive(fragment, output, 5, want, invalid), want);
        RL_CHECK_EQ(buffer.receive([&](uint8_t *, size_t) { return terminal; },
                                  output, 5, want, invalid), terminal);
        RL_CHECK_EQ(buffer.receive([](uint8_t *target, size_t length) {
            memset(target, 7, length); return static_cast<int>(length);
        }, output, 5, want, invalid), 5);
        for (size_t i = 0; i < 5; ++i) RL_CHECK_EQ(output[i], 7);
    }
    RL_CHECK_EQ(buffer.receive(fragment, output, 5, want, invalid), want);
    // The SDK cannot change a pending BIO request and reinterpret its prefix.
    RL_CHECK_EQ(buffer.receive(fragment, output, 4, want, invalid), invalid);
    RL_CHECK_EQ(buffer.receive(fragment, output, 5, want, invalid), want);
    buffer.reset(); // Reconnect never reuses bytes from the old socket.
    // Large bodies retain ordinary short-read semantics; waiting for an
    // entire TLS record could deadlock a small TCP receive window.
    RL_CHECK_EQ(buffer.receive(fragment, output, 8, want, invalid), 2);
    RL_CHECK_EQ(output[0], 23);
    RL_CHECK_EQ(buffer.receive(fragment, nullptr, 5, want, invalid), invalid);
    return true;
}
