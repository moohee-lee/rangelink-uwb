#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-v5-boot.XXXXXX")"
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

# Keep this closure explicit.  Besides making the focused test independent of
# unrelated migration-delivery work, this is an executable preview of the
# Role-3 source partition: no Role-1 transport or Role-2 rescue service TU is
# compiled into either binary.
library_sources=(
    "${firmware_dir}/lib/rangelink_core/src/alias.cpp"
    "${firmware_dir}/lib/rangelink_core/src/presence_evaluator.cpp"
    "${firmware_dir}/lib/rangelink_core/src/replay_window.cpp"
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp"
    "${firmware_dir}/lib/rangelink_production/src/persistent_state.cpp"
    "${firmware_dir}/lib/rangelink_production/src/signed_ota.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_image_descriptor.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_installer_contract.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_factory_normalization.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_transaction_contract.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_journal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_reconciliation.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_coordinator.cpp"
    "${firmware_dir}/lib/rangelink_production/src/legacy_ota_bridge.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_lifecycle.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_operational_intent.cpp"
    "${firmware_dir}/lib/rangelink_production/src/state_capsule_v5.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_authority.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_ota.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_v5_operational_boot.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_v5_operational_owner.cpp"
    "${firmware_dir}/lib/rangelink_production/src/v5_active_publication.cpp"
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

"${cxx}" "${common_flags[@]}" \
    -DRANGELINK_V5_OPERATIONAL_BOOT_COORDINATOR_ONLY=1 \
    "${firmware_dir}/test_standalone/test_platform_v5_operational_boot.cpp" \
    "${library_sources[@]}" "${openssl_libs[@]}" \
    -o "${build_dir}/platform_v5_operational_boot_tests"

"${cxx}" "${common_flags[@]}" \
    "${firmware_dir}/test_standalone/test_platform_v5_operational_boot_adapter.cpp" \
    "${library_sources[@]}" "${openssl_libs[@]}" \
    -o "${build_dir}/platform_v5_operational_boot_adapter_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/platform_v5_operational_boot_tests"
ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/platform_v5_operational_boot_adapter_tests"

python3 \
    "${firmware_dir}/scripts/tests/test_platform_ota_boot_guard_memory_projection.py" \
    --source "${firmware_dir}/lib/rangelink_production/src/platform_ota.cpp" \
    --header "${firmware_dir}/lib/rangelink_production/src/rangelink_production/platform_ota.h"
