"""Exercise the production SPI port with a checked, byte-accurate fake bus."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "firmware/lib/rangelink_production/src/platform_dw3000_spi.cpp"


class Dw3000SpiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="rangelink-spi-")
        cls.path = Path(cls.temp.name)
        (cls.path / "Arduino.h").write_text("""
#pragma once
#include <cstdint>
#include <cstddef>
#define LOW 0
#define HIGH 1
void digitalWrite(uint8_t, int);
void delayMicroseconds(unsigned);
""")
        (cls.path / "SPI.h").write_text("""
#pragma once
#include "Arduino.h"
struct SPISettings { unsigned clock; };
struct SPIClass {
    void beginTransaction(const SPISettings &);
    void endTransaction();
    void writeBytes(const uint8_t *, uint32_t);
    void transferBytes(const uint8_t *, uint8_t *, uint32_t);
};
extern SPIClass SPI;
""")
        (cls.path / "test.cpp").write_text(r'''
#include "SPI.h"
#include <cassert>
#include <cstdlib>
#include <vector>
SPIClass SPI;
uint8_t _ss = 4;
static SPISettings settings{7000000};
const SPISettings *_currentSPI = &settings;
static int stage = 0;
static size_t transferred = 0, read_calls = 0, write_calls = 0;
static std::vector<uint8_t> sent;
void SPIClass::beginTransaction(const SPISettings &s) {
    assert(stage == 0 && &s == _currentSPI && s.clock == 7000000);
    stage = 1;
}
void digitalWrite(uint8_t pin, int value) {
    assert(pin == 4);
    if (value == LOW) { assert(stage == 1); stage = 2; }
    else { assert(stage == 3); stage = 4; }
}
void delayMicroseconds(unsigned us) { assert(stage == 2 && us == 5); stage = 3; }
void SPIClass::endTransaction() { assert(stage == 4); stage = 5; }
void SPIClass::writeBytes(const uint8_t *p, uint32_t n) {
    assert(stage == 2 && p && n && n <= 64); ++write_calls;
    assert(reinterpret_cast<uintptr_t>(p) % 4 == 0);
    sent.insert(sent.end(), p, p + n);
}
void SPIClass::transferBytes(const uint8_t *input, uint8_t *out, uint32_t n) {
    assert(stage == 2 && input && out && n > 0 && n <= 64); ++read_calls;
    assert(reinterpret_cast<uintptr_t>(input) % 4 == 0);
    assert(reinterpret_cast<uintptr_t>(out) % 4 == 0);
    for (uint32_t i = 0; i < n; ++i) {
        sent.push_back(input[i]);
        if (sent.size() <= 3) {
            out[i] = 0xF6; // Data received during the header must be discarded.
        } else {
            assert(input[i] == 0); // Preserve the pinned driver's MOSI dummy bytes.
            out[i] = static_cast<uint8_t>((transferred++ * 13 + 7) % 251);
        }
    }
}
extern "C" int __wrap__Z11readfromspitPhtS_(uint16_t, uint8_t *, uint16_t, uint8_t *);
extern "C" int __wrap__Z10writetospitPhtS_(uint16_t, uint8_t *, uint16_t, uint8_t *);
int main(int argc, char **argv) {
    assert(argc == 3);
    const int operation = std::atoi(argv[1]);
    const uint16_t length = static_cast<uint16_t>(std::atoi(argv[2]));
    uint8_t header[] = {0xA5, 0x19, 0x7C};
    if (operation == 2) {
        assert(__wrap__Z11readfromspitPhtS_(1, nullptr, 0, nullptr) == -1);
        assert(__wrap__Z11readfromspitPhtS_(0, nullptr, 1, nullptr) == -1);
        assert(__wrap__Z10writetospitPhtS_(1, nullptr, 0, nullptr) == -1);
        assert(__wrap__Z10writetospitPhtS_(0, nullptr, 1, nullptr) == -1);
        assert(stage == 0 && sent.empty());
        return 0;
    }
    std::vector<uint8_t> buffer(static_cast<size_t>(length) + 2, 0xCC);
    if (operation == 0) {
        assert(__wrap__Z11readfromspitPhtS_(3, header, length, buffer.data() + 1) == 0);
        for (size_t i = 0; i < length; ++i)
            assert(buffer[i + 1] == static_cast<uint8_t>((i * 13 + 7) % 251));
        assert(read_calls + write_calls == (static_cast<size_t>(length) + 3 + 63) / 64);
        assert(write_calls == (length ? 0U : 1U) && transferred == length);
    } else {
        for (size_t i = 0; i < length; ++i) buffer[i + 1] = static_cast<uint8_t>(i * 7);
        const auto before = buffer;
        assert(__wrap__Z10writetospitPhtS_(3, header, length, buffer.data() + 1) == 0);
        assert(buffer == before && read_calls == 0);
        assert(write_calls == (static_cast<size_t>(length) + 3 + 63) / 64);
        for (size_t i = 0; i < length; ++i) assert(sent[i + 3] == buffer[i + 1]);
    }
    assert(stage == 5 && sent.size() == static_cast<size_t>(length) + 3);
    assert(sent[0] == 0xA5 && sent[1] == 0x19 && sent[2] == 0x7C);
    assert(header[0] == 0xA5 && header[1] == 0x19 && header[2] == 0x7C);
    assert(buffer.front() == 0xCC && buffer.back() == 0xCC);
}
''')
        cls.binary = cls.path / "spi-tests"
        subprocess.run([
            os.environ.get("CXX", "c++"), "-std=c++17", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-DARDUINO_ARCH_ESP32=1", "-DRANGELINK_PRODUCTION=1",
            f"-I{cls.path}", str(SOURCE), str(cls.path / "test.cpp"), "-o", str(cls.binary),
        ], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_reads_preserve_every_byte_and_transaction_across_fifo_boundaries(self):
        for length in (0, 1, 4, 32, 60, 61, 62, 63, 64, 65, 127, 255, 65535):
            with self.subTest(length=length):
                subprocess.run([str(self.binary), "0", str(length)], check=True)

    def test_writes_preserve_header_body_and_source_buffers(self):
        for length in (0, 1, 4, 32, 60, 61, 62, 63, 64, 65, 127, 255, 65535):
            with self.subTest(length=length):
                subprocess.run([str(self.binary), "1", str(length)], check=True)

    def test_invalid_buffers_never_select_the_radio(self):
        subprocess.run([str(self.binary), "2", "0"], check=True)


if __name__ == "__main__":
    unittest.main()
