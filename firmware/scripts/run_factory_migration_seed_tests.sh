#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-factory-seed.XXXXXX")"
cleanup() {
    rm -rf -- "${build_dir}"
}
trap cleanup EXIT

if ! command -v pkg-config >/dev/null 2>&1 || \
   ! pkg-config --exists openssl; then
    printf '%s\n' 'OpenSSL development package is required' >&2
    exit 2
fi
read -r -a openssl_libs <<< "$(pkg-config --libs openssl)"
openssl_cflags_text="$(pkg-config --cflags openssl)"
openssl_cflags=()
if [[ -n "${openssl_cflags_text}" ]]; then
    read -r -a openssl_cflags <<< "${openssl_cflags_text}"
fi

sources=(
    "${firmware_dir}/test_standalone/test_factory_migration_seed.cpp"
    "${firmware_dir}/lib/rangelink_core/src/alias.cpp"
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
    "${firmware_dir}/lib/rangelink_production/src/rescue_ota_session.cpp"
    "${firmware_dir}/lib/rangelink_production/src/state_capsule_v5.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_authority.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_lifecycle.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_operational_intent.cpp"
    "${firmware_dir}/lib/rangelink_production/src/factory_migration_seed.cpp"
)

"${CXX:-c++}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -DRANGELINK_FACTORY_PROVISIONING_TOOL=1 \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    "${openssl_cflags[@]}" -fsanitize=address,undefined -pthread \
    "${sources[@]}" "${openssl_libs[@]}" \
    -o "${build_dir}/factory_migration_seed_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/factory_migration_seed_tests"
