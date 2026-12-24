#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"

if [[ -n "${PYTHON:-}" ]]; then
    python_command="${PYTHON}"
elif [[ -x "${repository_dir}/.venv/bin/python" ]]; then
    python_command="${repository_dir}/.venv/bin/python"
else
    python_command="python3"
fi

build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-migration-release.XXXXXX")"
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
    "${firmware_dir}/test_standalone/test_platform_migration_release.cpp"
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_migration.cpp"
)
common_flags=(
    -std=c++17 -O1 -g -fno-omit-frame-pointer
    -pthread
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations
    -DRANGELINK_NATIVE_TESTING=1
    -I"${firmware_dir}/lib/rangelink_production/src"
    -I"${firmware_dir}/lib/rangelink_core/src"
    -I"${repository_dir}/protocol/generated/cpp"
    "${openssl_cflags[@]}"
    -fsanitize=address,undefined
)

PYTHONDONTWRITEBYTECODE=1 "${python_command}" \
    "${firmware_dir}/scripts/tests/test_platform_migration_memory_projection.py" \
    --source \
    "${firmware_dir}/lib/rangelink_production/src/platform_migration.cpp" \
    --header \
    "${firmware_dir}/lib/rangelink_production/src/rangelink_production/platform_migration.h"

for role in 1 2; do
    output="${build_dir}/platform_migration_release_role${role}"
    "${cxx}" "${common_flags[@]}" \
        -DRANGELINK_OTA_IMAGE_ROLE="${role}" \
        "${sources[@]}" "${openssl_libs[@]}" -o "${output}"
    ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
    UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
        "${output}"
done

printf '%s\n' \
    'Platform migration lazy allocation/release ASan+UBSan: PASS (roles 1,2)'
