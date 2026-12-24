#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-role1-exact-write.XXXXXX")"
cleanup() {
    rm -rf -- "${build_dir}"
}
trap cleanup EXIT

cxx="${CXX:-c++}"
if ! command -v pkg-config >/dev/null 2>&1 || \
   ! pkg-config --exists openssl; then
    printf '%s\n' 'OpenSSL development package is required' >&2
    exit 2
fi
openssl_cflags_text="$(pkg-config --cflags openssl)"
openssl_cflags=()
if [[ -n "${openssl_cflags_text}" ]]; then
    read -r -a openssl_cflags <<< "${openssl_cflags_text}"
fi
read -r -a openssl_libs <<< "$(pkg-config --libs openssl)"

sources=(
    "${firmware_dir}/test_standalone/test_role1_migration_exact_write_pump.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_migration_exact_write_pump.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_migration_transport_journal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp"
)

"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -DRANGELINK_NATIVE_TESTING=1 \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    "${openssl_cflags[@]}" -fsanitize=address,undefined \
    "${sources[@]}" "${openssl_libs[@]}" \
    -o "${build_dir}/role1_migration_exact_write_pump_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/role1_migration_exact_write_pump_tests"
