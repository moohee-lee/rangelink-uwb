#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-role1-plan.XXXXXX")"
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
    "${firmware_dir}/test_standalone/test_trusted_role1_migration_plan.cpp"
    "${firmware_dir}/lib/rangelink_core/src/alias.cpp"
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp"
    "${firmware_dir}/lib/rangelink_production/src/persistent_state.cpp"
    "${firmware_dir}/lib/rangelink_production/src/signed_ota.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_image_descriptor.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_installer_contract.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_transaction_contract.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_journal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_reconciliation.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ota_coordinator.cpp"
    "${firmware_dir}/lib/rangelink_production/src/legacy_ota_bridge.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_lifecycle.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_operational_intent.cpp"
    "${firmware_dir}/lib/rangelink_production/src/state_capsule_v5.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_authority.cpp"
    "${firmware_dir}/lib/rangelink_production/src/rescue_ota_session.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_role1_rescue_installer.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_migration_transport_journal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/trusted_role1_migration_plan.cpp"
)

"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -DRANGELINK_NATIVE_TESTING=1 \
    -DRANGELINK_ROLE1_PLAN_STANDALONE=1 \
    -DRANGELINK_FACTORY_PROVISIONING_TOOL=1 \
    -I"${firmware_dir}/test_native" \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    "${openssl_cflags[@]}" \
    -fsanitize=address,undefined -pthread \
    "${sources[@]}" "${openssl_libs[@]}" \
    -o "${build_dir}/trusted_role1_migration_plan_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/trusted_role1_migration_plan_tests"

platformio_cache_root="${RANGELINK_PLATFORMIO_CORE_ROOT:-${XDG_CACHE_HOME:-${HOME}/.cache}/rangelink-platformio}"
idf_root="${RANGELINK_IDF_ROOT:-${platformio_cache_root}/rangelink_production/packages/framework-espidf}"
idf_contract="${firmware_dir}/scripts/tests/test_role1_ota_sdk_contract.py"
if [[ -f "${idf_root}/components/app_update/esp_ota_ops.c" ]]; then
    python3 "${idf_contract}" \
        --idf-root "${idf_root}" \
        --adapter "${firmware_dir}/lib/rangelink_production/src/platform_role1_rescue_installer.cpp" \
        --runtime "${firmware_dir}/lib/rangelink_production/src/role1_migration_runtime.cpp" \
        --continuation "${firmware_dir}/lib/rangelink_production/src/platform_role1_migration_continuation.cpp" \
        --plan "${firmware_dir}/lib/rangelink_production/src/trusted_role1_migration_plan.cpp"
elif [[ "${RANGELINK_REQUIRE_IDF_OTA_SOURCE_CONTRACT:-0}" == "1" ]]; then
    printf 'required Role1 ESP-IDF OTA source contract root is absent: %s\n' \
        "${idf_root}" >&2
    exit 2
else
    printf 'role1 ESP-IDF OTA source contract: SKIP (SDK source not installed)\n'
fi
