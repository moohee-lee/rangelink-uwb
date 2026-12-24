#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-operational-intent.XXXXXX")"
cleanup() {
    rm -rf -- "${build_dir}"
}
trap cleanup EXIT
cxx="${CXX:-c++}"
stack_usage_ceiling=3072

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
    "${firmware_dir}/test_standalone/test_migration_operational_intent.cpp"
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
    "${firmware_dir}/lib/rangelink_production/src/state_capsule_v5.cpp"
    "${firmware_dir}/lib/rangelink_production/src/rescue_ota_session.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_authority.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_operational_intent.cpp"
)

"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -DRANGELINK_NATIVE_TESTING=1 \
    -I"${firmware_dir}/test_native" \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    "${openssl_cflags[@]}" \
    -fsanitize=address,undefined -pthread \
    "${sources[@]}" "${openssl_libs[@]}" \
    -o "${build_dir}/migration_operational_intent_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/migration_operational_intent_tests"

# Keep the production (macro-free) boot-path frame below a fixed ESP32 budget.
# This repository targets board=esp32dev, so accepting an S2/S3 or host report
# would make the number non-reproducible and could hide a production regression.
stack_compiler="${RANGELINK_STACK_USAGE_CXX:-}"
if [[ -z "${stack_compiler}" ]] && \
        command -v xtensa-esp32-elf-g++ >/dev/null 2>&1; then
    stack_compiler="$(command -v xtensa-esp32-elf-g++)"
fi
platformio_core_dir="${PLATFORMIO_CORE_DIR:-}"
if [[ -z "${platformio_core_dir}" ]] && command -v python3 >/dev/null 2>&1; then
    platformio_core_dir="$(python3 -c \
        'from pathlib import Path; print(Path.home() / ".platformio")')"
fi
if [[ -z "${stack_compiler}" && -n "${platformio_core_dir}" ]]; then
    for candidate in \
        "${platformio_core_dir}/tools/toolchain-xtensa-esp-elf/bin/xtensa-esp32-elf-g++" \
        "${platformio_core_dir}/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32-elf-g++" \
        "${platformio_core_dir}/packages/toolchain-xtensa-esp32/bin/xtensa-esp32-elf-g++"; do
        if [[ -x "${candidate}" ]]; then
            stack_compiler="${candidate}"
            break
        fi
    done
fi
if [[ -z "${stack_compiler}" || ! -x "${stack_compiler}" ]]; then
    printf '%s\n' \
        'Pinned PlatformIO xtensa-esp32-elf-g++ is required for the stack ceiling check' >&2
    exit 2
fi
stack_compiler_machine="$("${stack_compiler}" -dumpmachine)"
if [[ "$(basename "${stack_compiler}")" != "xtensa-esp32-elf-g++" ]] || \
        { [[ "${stack_compiler_machine}" != "xtensa-esp-elf" ]] && \
          [[ "${stack_compiler_machine}" != "xtensa-esp32-elf" ]]; }; then
    printf 'Wrong stack compiler target: %s (%s)\n' \
        "${stack_compiler}" "${stack_compiler_machine}" >&2
    exit 2
fi
stack_compiler_version="$("${stack_compiler}" -dumpfullversion -dumpversion)"
if [[ "${stack_compiler_version}" != "14.2.0" ]]; then
    printf 'Wrong stack compiler version: %s (expected 14.2.0)\n' \
        "${stack_compiler_version}" >&2
    exit 2
fi

stack_object="${build_dir}/migration_operational_intent_stack.o"
stack_report="${build_dir}/migration_operational_intent_stack.su"
if ! "${stack_compiler}" -std=gnu++2b \
        -mlongcalls -fno-rtti -fno-exceptions \
        -fno-jump-tables -fno-shrink-wrap \
        -fno-tree-switch-conversion -fstrict-volatile-bitfields \
        -fno-builtin-memcpy -fno-builtin-memset -fno-builtin-bzero \
        -Wall -Wextra -Wpedantic -Werror -Wframe-larger-than=3072 \
        -fstack-usage -Os \
        -DRANGELINK_OTA_READER_ABI=5 \
        -DRANGELINK_OTA_JOURNAL_ABI=1 \
        -DRANGELINK_OTA_AUTHORITY_ABI=1 \
        -DRANGELINK_OTA_SOFTWARE_VERSION=1ULL \
        -DRANGELINK_OTA_SECURE_VERSION=1 \
        -DRANGELINK_PRODUCTION=1 \
        -DRANGELINK_OTA_IMAGE_ROLE=1 \
        -DRANGELINK_OTA_WRITER_SCHEMA=4 \
        -DRANGELINK_OTA_READABLE_SCHEMA_MASK=0x18 \
        -DRANGELINK_OTA_FEATURE_MASK=0 \
        -I"${firmware_dir}/lib/rangelink_production/src" \
        -I"${firmware_dir}/lib/rangelink_core/src" \
        -I"${repository_dir}/protocol/generated/cpp" \
        -c "${firmware_dir}/lib/rangelink_production/src/migration_operational_intent.cpp" \
        -o "${stack_object}" || [[ ! -s "${stack_report}" ]]; then
    printf '%s\n' 'Production ESP32 stack-usage compile failed' >&2
    exit 2
fi

stage_stack_line="$(grep -F \
    'AtomicMigrationOperationalIntentStore::stageVerifiedPlan' \
    "${stack_report}" || true)"
if [[ -z "${stage_stack_line}" ]] || \
        [[ "$(printf '%s\n' "${stage_stack_line}" | wc -l | tr -d ' ')" != 1 ]]; then
    printf '%s\n' 'Expected exactly one stageVerifiedPlan stack record' >&2
    exit 1
fi
stage_stack_bytes="$(printf '%s\n' "${stage_stack_line}" | \
    awk -F $'\t' '{print $2}')"
stage_stack_qualifier="$(printf '%s\n' "${stage_stack_line}" | \
    awk -F $'\t' '{print $3}')"
if [[ ! "${stage_stack_bytes}" =~ ^[0-9]+$ ]]; then
    printf 'Invalid stageVerifiedPlan stack record: %s\n' \
        "${stage_stack_line}" >&2
    exit 1
fi
if [[ "${stage_stack_qualifier}" != "static" ]]; then
    printf 'Non-static stageVerifiedPlan stack record: %s\n' \
        "${stage_stack_line}" >&2
    exit 1
fi
if (( stage_stack_bytes > stack_usage_ceiling )); then
    printf 'stageVerifiedPlan stack usage %s exceeds ceiling %s bytes\n' \
        "${stage_stack_bytes}" "${stack_usage_ceiling}" >&2
    exit 1
fi
printf 'migration operational intent stack: PASS (%s/%s bytes, ESP32 GCC %s)\n' \
    "${stage_stack_bytes}" "${stack_usage_ceiling}" \
    "${stack_compiler_version}"
