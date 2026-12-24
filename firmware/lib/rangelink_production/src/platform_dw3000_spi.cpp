#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_PRODUCTION)

#include <Arduino.h>
#include <SPI.h>
#include <string.h>

// Keep the pinned vendor driver and diagnostic image unchanged. The production
// link wraps only its two raw SPI entry points. Preserve its selected clock,
// byte order, chip-select envelope and final hold time, while using the ESP32
// FIFO instead of one SPI operation per byte inside the 2 ms UWB exchange.
extern uint8_t _ss;
extern const SPISettings *_currentSPI;

// Most register operations fit in a single FIFO transaction including the
// address. The ESP32 HAL fetches whole words even for a one-byte address.
// Stage exactly the requested bytes in aligned storage and clock no padding.
static int transferRegister(
    uint16_t header_length, const uint8_t *header,
    uint16_t length, uint8_t *data, bool read
) {
    if ((header_length != 0 && header == nullptr) ||
        (length != 0 && data == nullptr)) return -1;
    uint32_t fifo[16] = {};
    auto *bytes = reinterpret_cast<uint8_t *>(fifo);
    SPI.beginTransaction(*_currentSPI);
    digitalWrite(_ss, LOW);
    while (header_length || length) {
        const size_t prefix = header_length < sizeof(fifo) ? header_length : sizeof(fifo);
        const size_t space = sizeof(fifo) - prefix;
        const size_t count = length < space ? length : space;
        if (prefix) {
            memcpy(bytes, header, prefix);
            header += prefix;
            header_length -= prefix;
        }
        if (read && count) {
            memset(bytes + prefix, 0, count); // Vendor JUNK, also on later chunks.
            SPI.transferBytes(bytes, bytes, prefix + count);
            memcpy(data, bytes + prefix, count);
        } else {
            if (count) memcpy(bytes + prefix, data, count);
            SPI.writeBytes(bytes, prefix + count);
        }
        if (count) data += count;
        length -= count;
    }
    delayMicroseconds(5);
    digitalWrite(_ss, HIGH);
    SPI.endTransaction();
    // A write can contain STS key material.
    volatile uint32_t *wipe = fifo;
    for (size_t i = 0; i < sizeof(fifo) / sizeof(*fifo); ++i) wipe[i] = 0;
    return 0;
}

extern "C" int __wrap__Z11readfromspitPhtS_(
    uint16_t header_length, uint8_t *header,
    uint16_t read_length, uint8_t *output
) {
    return transferRegister(header_length, header, read_length, output, true);
}

extern "C" int __wrap__Z10writetospitPhtS_(
    uint16_t header_length, uint8_t *header,
    uint16_t body_length, uint8_t *body
) {
    return transferRegister(header_length, header, body_length, body, false);
}

#endif
