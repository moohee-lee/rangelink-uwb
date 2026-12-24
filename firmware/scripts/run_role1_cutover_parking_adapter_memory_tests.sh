#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-cutover-memory.XXXXXX")"
cleanup() {
    rm -rf -- "${build_dir}"
}
trap cleanup EXIT

PYTHONDONTWRITEBYTECODE=1 python3 \
    "${script_dir}/tests/test_role1_cutover_parking_adapter_memory.py"

cxx="${CXX:-c++}"
"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror \
    -DRANGELINK_ROLE1_CUTOVER_ADAPTER_MEMORY_STANDALONE=1 \
    -I"${firmware_dir}/test_native" \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    -fsanitize=address,undefined \
    "${firmware_dir}/test_native/test_role1_cutover_parking_resources.cpp" \
    -o "${build_dir}/role1_cutover_parking_adapter_memory_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/role1_cutover_parking_adapter_memory_tests"

printf '%s\n' 'Role1 cutover parking adapter memory: PASS'
