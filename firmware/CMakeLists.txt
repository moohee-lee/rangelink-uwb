cmake_minimum_required(VERSION 3.16.0)

# Bound transient elliptic-curve precomputation in the INTERNAL-only TLS heap.
# Curve/key sizes and verification stay unchanged; smaller windows trade a
# little multiplication time for lower peak memory during BLE/UWB coexistence.
add_compile_definitions(MBEDTLS_ECP_WINDOW_SIZE=2)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(firmware)
