#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-role1-boot-resources.XXXXXX")"
cleanup() {
    rm -rf -- "${build_dir}"
}
trap cleanup EXIT

cxx="${CXX:-c++}"
"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -fsanitize=address,undefined \
    "${firmware_dir}/test_standalone/test_role1_migration_boot_resources.cpp" \
    -o "${build_dir}/role1_migration_boot_resources_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/role1_migration_boot_resources_tests"
