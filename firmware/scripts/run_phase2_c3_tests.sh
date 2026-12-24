#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-phase2-c3.XXXXXX")"
cleanup_build_dir() {
    rm -rf -- "${build_dir}"
}
trap cleanup_build_dir EXIT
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
    "${firmware_dir}/test_native/test_ota_platform_integration.cpp"
    "${firmware_dir}/lib/rangelink_core/src/alias.cpp"
    "${firmware_dir}/lib/rangelink_core/src/presence_evaluator.cpp"
    "${firmware_dir}/lib/rangelink_core/src/replay_window.cpp"
    "${firmware_dir}/lib/rangelink_production/src/crypto_provider.cpp"
    "${firmware_dir}/lib/rangelink_production/src/controller_challenge.cpp"
    "${firmware_dir}/lib/rangelink_production/src/controller_rotation.cpp"
    "${firmware_dir}/lib/rangelink_production/src/owner_recovery.cpp"
    "${firmware_dir}/lib/rangelink_production/src/persistent_state.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_wifi.cpp"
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
    "${firmware_dir}/lib/rangelink_production/src/tls_identity_rotation.cpp"
    "${firmware_dir}/lib/rangelink_production/src/migration_authority.cpp"
    "${firmware_dir}/lib/rangelink_production/src/wifi_credential_journal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/rescue_ota_session.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_role1_rescue_installer.cpp"
    "${firmware_dir}/lib/rangelink_production/src/trusted_role1_migration_plan.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_migration_transport_journal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_migration_exact_write_pump.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_replay_floor_catchup.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_role1_migration_continuation.cpp"
    "${firmware_dir}/lib/rangelink_production/src/platform_role1_migration_journal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_migration_transport_service.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_migration_runtime.cpp"
    "${firmware_dir}/lib/rangelink_production/src/role1_migration_frames.cpp"
    "${firmware_dir}/lib/rangelink_production/src/lan_protocol.cpp"
    "${firmware_dir}/lib/rangelink_production/src/lan_serialization.cpp"
    "${firmware_dir}/lib/rangelink_production/src/lan_control.cpp"
    "${firmware_dir}/lib/rangelink_production/src/lan_receipt_journal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ble_application.cpp"
    "${firmware_dir}/lib/rangelink_production/src/registration_access.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ble_channel_renewal.cpp"
    "${firmware_dir}/lib/rangelink_production/src/ble_handshake.cpp"
    "${firmware_dir}/lib/rangelink_production/src/cbor.cpp"
    "${firmware_dir}/lib/rangelink_production/src/secure_channel.cpp"
    "${firmware_dir}/lib/rangelink_production/src/psts_crypto.cpp"
    "${firmware_dir}/lib/rangelink_production/src/presence_policy.cpp"
    "${firmware_dir}/lib/rangelink_production/src/admission_control.cpp"
    "${firmware_dir}/lib/rangelink_production/src/pairing.cpp"
    "${firmware_dir}/lib/rangelink_production/src/wire.cpp"
)

"${cxx}" -std=c++17 -O1 -g -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -Wno-deprecated-declarations \
    -DRANGELINK_OTA_C2A_STANDALONE=1 \
    -DRANGELINK_PHASE2_C3_STANDALONE=1 \
    -I"${firmware_dir}/test_native" \
    -I"${firmware_dir}/lib/rangelink_production/src" \
    -I"${firmware_dir}/lib/rangelink_core/src" \
    -I"${repository_dir}/protocol/generated/cpp" \
    "${openssl_cflags[@]}" \
    -fsanitize=address,undefined -pthread "${sources[@]}" "${openssl_libs[@]}" \
    -o "${build_dir}/phase2_c3_tests"

ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/phase2_c3_tests"
printf '%s\n' \
    'Phase 2 C3 native integration: PASS (8 tests; role-1 migration chain linked)'
