#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-factory-receipt-producer.XXXXXX")"
cleanup() {
    rm -rf -- "${build_dir}"
}
trap cleanup EXIT
cxx="${CXX:-c++}"

if ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists openssl; then
    printf '%s\n' 'OpenSSL development package is required' >&2
    exit 2
fi
openssl_cflags_text="$(pkg-config --cflags openssl)"
openssl_cflags=()
if [[ -n "${openssl_cflags_text}" ]]; then
    read -r -a openssl_cflags <<< "${openssl_cflags_text}"
fi
read -r -a openssl_libs <<< "$(pkg-config --libs openssl)"

"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -fsanitize=address,undefined \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    "${openssl_cflags[@]}" \
    "${firmware_dir}/test_standalone/test_factory_runtime_receipt_producer.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/factory_runtime_receipt.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/factory_runtime_receipt_producer.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp" \
    "${openssl_libs[@]}" \
    -o "${build_dir}/factory_runtime_receipt_producer_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/factory_runtime_receipt_producer_tests"
