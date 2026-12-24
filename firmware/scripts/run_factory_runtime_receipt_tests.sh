#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-factory-receipt.XXXXXX")"
cleanup() {
    rm -rf -- "${build_dir}"
}
trap cleanup EXIT
cxx="${CXX:-c++}"

"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror \
    -fsanitize=address,undefined \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    "${firmware_dir}/test_standalone/test_factory_runtime_receipt.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/factory_runtime_receipt.cpp" \
    -o "${build_dir}/factory_runtime_receipt_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/factory_runtime_receipt_tests"

