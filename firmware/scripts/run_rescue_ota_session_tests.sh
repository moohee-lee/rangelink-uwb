#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-rescue-ota-session.XXXXXX")"
trap 'rm -rf "${build_dir}"' EXIT
cxx="${CXX:-c++}"

if ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists openssl; then
    printf '%s\n' 'OpenSSL development package is required' >&2
    exit 2
fi
read -r -a openssl_cflags <<< "$(pkg-config --cflags openssl)"
read -r -a openssl_libs <<< "$(pkg-config --libs openssl)"

"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -DRANGELINK_RESCUE_OTA_STANDALONE=1 \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    "${openssl_cflags[@]}" \
    -fsanitize=address,undefined -pthread \
    "${firmware_dir}/test_native/test_rescue_ota_session.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/rescue_ota_session.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/signed_ota.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp" \
    "${openssl_libs[@]}" \
    -o "${build_dir}/rescue_ota_session_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/rescue_ota_session_tests"
