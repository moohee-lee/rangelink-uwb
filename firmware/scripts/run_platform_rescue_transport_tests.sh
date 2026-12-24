#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-rescue-transport.XXXXXX")"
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

sources=(
    "${firmware_dir}/test_standalone/test_platform_rescue_transport.cpp"
    "${firmware_dir}/lib/rangelink_production/src/rescue_transport_binding.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_rescue_transport.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_rescue_ota.cpp"
    "${firmware_dir}/lib/rangelink_production/src/rescue_discovery_scope.cpp"
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp"
)

linker_gc=(-Wl,--gc-sections)
if [[ "$(uname -s)" == "Darwin" ]]; then
    linker_gc=(-Wl,-dead_strip)
fi

"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -ffunction-sections -fdata-sections \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -DRANGELINK_RESCUE_TRANSPORT_STANDALONE=1 \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    "${openssl_cflags[@]}" \
    -fsanitize=address,undefined -pthread \
    "${sources[@]}" "${openssl_libs[@]}" "${linker_gc[@]}" \
    -o "${build_dir}/platform_rescue_transport_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/platform_rescue_transport_tests"

# The pure exporter-binding projection is shared by platform_migration in
# both shipped roles. Compile and link it under the exact Role-1 production
# defines so the Role-2-only listener source can never mask a missing symbol.
"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -ffunction-sections -fdata-sections \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -DRANGELINK_PRODUCTION=1 -DRANGELINK_OTA_IMAGE_ROLE=1 \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    "${openssl_cflags[@]}" \
    -fsanitize=address,undefined -pthread \
    "${firmware_dir}/test_standalone/test_rescue_transport_binding_role1.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/rescue_transport_binding.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/rescue_discovery_scope.cpp" \
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp" \
    "${openssl_libs[@]}" "${linker_gc[@]}" \
    -o "${build_dir}/rescue_transport_binding_role1"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/rescue_transport_binding_role1"
printf '%s\n' 'platform rescue transport role1 binding link: PASS'
