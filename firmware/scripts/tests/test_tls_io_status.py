"""Run the production TLS retry predicate with stale socket errno values."""

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


class TlsIoStatusTest(unittest.TestCase):
    def test_only_tls_want_io_is_retryable_even_when_errno_is_stale(self):
        source = (ROOT / "firmware/lib/rangelink_production/src/platform_lan.cpp").read_text()
        start = source.index("bool isWantIo(ssize_t result)")
        predicate = source[start:source.index("\n}", start) + 2]
        program = """
#include <cerrno>
#include <sys/types.h>
#define ESP_TLS_ERR_SSL_WANT_READ -0x6900
#define ESP_TLS_ERR_SSL_WANT_WRITE -0x6880
""" + predicate + """
int main() {
    for (int stale_errno : {0, EAGAIN, EWOULDBLOCK, EINTR}) {
        errno = stale_errno;
        if (!isWantIo(ESP_TLS_ERR_SSL_WANT_READ) ||
            !isWantIo(ESP_TLS_ERR_SSL_WANT_WRITE)) return 1;
        for (ssize_t result : {0, 1, -1, -0x7F00, -0x0010, -0x0050, -0x7180}) {
            errno = stale_errno;
            if (isWantIo(result)) return 2;
        }
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test.cpp").write_text("#include <initializer_list>\n" + program)
            subprocess.run(["c++", "-std=c++17", "-Wall", "-Werror", str(root / "test.cpp"),
                            "-o", str(root / "test")], check=True, capture_output=True)
            subprocess.run([str(root / "test")], check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
