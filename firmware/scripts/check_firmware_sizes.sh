#!/usr/bin/env bash
set -euo pipefail
umask 077

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
source "${script_dir}/production_temp_root.sh"
pio_command="${PIO:-pio}"
python_command="${PYTHON:-python3}"
pio_core_root="${RANGELINK_PLATFORMIO_CORE_ROOT:-${XDG_CACHE_HOME:-${HOME}/.cache}/rangelink-platformio}"
role1_release_spec="${RANGELINK_ROLE1_RELEASE_SPEC:-}"
role2_release_spec="${RANGELINK_ROLE2_RELEASE_SPEC:-}"
role3_release_spec="${RANGELINK_ROLE3_RELEASE_SPEC:-}"
role1_output_dir="${RANGELINK_ROLE1_OUTPUT_DIR:-}"
role2_output_dir="${RANGELINK_ROLE2_OUTPUT_DIR:-}"
role3_output_dir="${RANGELINK_ROLE3_OUTPUT_DIR:-}"
triad_receipt_output="${RANGELINK_TRIAD_RECEIPT_OUTPUT:-}"
maximum_app_bytes=$((0x400000))
warning_app_bytes=$((maximum_app_bytes * 90 / 100))

usage() {
    printf '사용법: %s --role1-release-spec /secure/role1-release-spec.json --role2-release-spec /secure/role2-release-spec.json --role3-release-spec /secure/role3-release-spec.json [--role1-output-dir /secure/role1 --role2-output-dir /secure/role2 --role3-output-dir /secure/role3 --triad-receipt-output /secure/triad.json]\n' "$0" >&2
    printf '%s\n' '호환 호출은 RANGELINK_ROLE1_RELEASE_SPEC, RANGELINK_ROLE2_RELEASE_SPEC, RANGELINK_ROLE3_RELEASE_SPEC를 모두 설정할 수 있습니다.' >&2
    printf '%s\n' '보존 출력을 요청하면 세 role output과 triad receipt 목적지를 모두 지정해야 합니다.' >&2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role1-release-spec)
            [[ $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            role1_release_spec="$2"
            shift 2
            ;;
        --role2-release-spec)
            [[ $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            role2_release_spec="$2"
            shift 2
            ;;
        --role3-release-spec)
            [[ $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            role3_release_spec="$2"
            shift 2
            ;;
        --role1-output-dir)
            [[ $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            role1_output_dir="$2"
            shift 2
            ;;
        --role2-output-dir)
            [[ $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            role2_output_dir="$2"
            shift 2
            ;;
        --role3-output-dir)
            [[ $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            role3_output_dir="$2"
            shift 2
            ;;
        --triad-receipt-output)
            [[ $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            triad_receipt_output="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage
            exit 2
            ;;
    esac
done
if [[ -z "${role1_release_spec}" || -z "${role2_release_spec}" ||
      -z "${role3_release_spec}" ]]; then
    usage
    exit 2
fi

explicit_output_count=0
for explicit_output in \
    "${role1_output_dir}" \
    "${role2_output_dir}" \
    "${role3_output_dir}" \
    "${triad_receipt_output}"; do
    if [[ -n "${explicit_output}" ]]; then
        ((explicit_output_count += 1))
    fi
done
if (( explicit_output_count != 0 && explicit_output_count != 4 )); then
    printf '%s\n' \
        '보존 production 출력은 세 role output과 triad receipt를 모두 지정해야 합니다.' >&2
    usage
    exit 2
fi
explicit_output_mode=0
if (( explicit_output_count == 4 )); then
    explicit_output_mode=1
fi

production_python="${pio_core_root}/rangelink_production/penv/bin/python"
if [[ ! -x "${production_python}" ]]; then
    printf '%s\n' '감사 대상 production PlatformIO core의 Python interpreter가 없습니다.' >&2
    exit 3
fi

release_temp_dir="$(rangelink_make_private_temp_directory rangelink-size-gate)"
release_temp_identity="$(
    rangelink_temp_directory_status "${release_temp_dir}"
)" || {
    printf '%s\n' 'Firmware size gate temporary directory identity is unavailable.' >&2
    exit 3
}
release_temp_cleanup_complete=0
cleanup_release_temp() {
    local observed_identity
    if (( release_temp_cleanup_complete )); then
        return 0
    fi
    if [[ ! -e "${release_temp_dir}" && ! -L "${release_temp_dir}" ]]; then
        printf '%s\n' 'Firmware size gate temporary directory disappeared before cleanup; quarantine the job.' >&2
        return 1
    fi
    if [[ -L "${release_temp_dir}" ]]; then
        printf '%s\n' 'Firmware size gate temporary directory became a symlink; quarantine it.' >&2
        return 1
    fi
    observed_identity="$(
        rangelink_temp_directory_status "${release_temp_dir}"
    )" || {
        printf '%s\n' 'Firmware size gate temporary directory cleanup is uncertain.' >&2
        return 1
    }
    if [[ "${observed_identity}" != "${release_temp_identity}" ]]; then
        printf '%s\n' 'Firmware size gate temporary directory identity changed; quarantine it.' >&2
        return 1
    fi
    /bin/rm -rf -- "${release_temp_dir}"
    if [[ -e "${release_temp_dir}" || -L "${release_temp_dir}" ]]; then
        printf '%s\n' 'Firmware size gate temporary directory remains after cleanup.' >&2
        return 1
    fi
    release_temp_cleanup_complete=1
}
trap cleanup_release_temp EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Diagnostic firmware remains an explicitly non-production PlatformIO build.
# Its idedata is accepted only by the diagnostic layout branch.
PLATFORMIO_CORE_DIR="${pio_core_root}/rangelink_diagnostic" \
    "${pio_command}" run -d "${firmware_dir}" -e rangelink_diagnostic
PLATFORMIO_CORE_DIR="${pio_core_root}/rangelink_diagnostic" \
    "${pio_command}" run -d "${firmware_dir}" -e rangelink_diagnostic \
    -t idedata >/dev/null
"${python_command}" "${script_dir}/check_build_flash_layout.py" \
    --environment rangelink_diagnostic
diagnostic_binary="${firmware_dir}/.pio/build/rangelink_diagnostic/firmware.bin"
if [[ ! -f "${diagnostic_binary}" ]]; then
    printf 'Missing expected binary: %s\n' "${diagnostic_binary}" >&2
    exit 2
fi
diagnostic_size="$(stat -f '%z' "${diagnostic_binary}" 2>/dev/null || stat -c '%s' "${diagnostic_binary}")"
printf 'rangelink_diagnostic firmware.bin: %s / %s bytes\n' \
    "${diagnostic_size}" "${maximum_app_bytes}"
if (( diagnostic_size > maximum_app_bytes )); then
    printf '%s\n' 'rangelink_diagnostic exceeds its OTA partition' >&2
    exit 3
fi
if (( diagnostic_size > warning_app_bytes )); then
    printf '%s\n' 'rangelink_diagnostic exceeds the 90% release size gate' >&2
    exit 4
fi

check_production_role() {
    local environment="$1"
    local release_spec="$2"
    local wrapper="$3"
    local output_dir="$4"

    # The production wrappers create a fresh isolated build, stream-validate
    # the private Schema-3 phase evidence and atomically publish only the fixed
    # public output set. Do not let legacy caller overrides bypass bootstrap.
    (
        unset PIO PYTHON
        unset RANGELINK_BUILD_BOOTSTRAP_ROOT
        unset RANGELINK_BUILD_SOURCE_SCRIPT_DIR
        unset RANGELINK_PRODUCTION_REPOSITORY_ROOT
        RANGELINK_PLATFORMIO_CORE_ROOT="${pio_core_root}" \
        RANGELINK_PRODUCTION_ENV="${environment}" \
            "${wrapper}" \
                --release-spec "${release_spec}" \
                --output-dir "${output_dir}"
    )
    "${production_python}" -E -s -B \
        "${script_dir}/check_build_flash_layout.py" \
        --environment "${environment}" \
        --release-spec "${release_spec}" \
        --published-build-output "${output_dir}"
}

if (( explicit_output_mode )); then
    role1_output="${role1_output_dir}"
    role2_output="${role2_output_dir}"
    role3_output="${role3_output_dir}"
else
    role1_output="${release_temp_dir}/rangelink_production"
    role2_output="${release_temp_dir}/rangelink_production_rescue"
    role3_output="${release_temp_dir}/rangelink_production_v5"
fi

check_production_role \
    rangelink_production \
    "${role1_release_spec}" \
    "${script_dir}/build_production.sh" \
    "${role1_output}"
check_production_role \
    rangelink_production_rescue \
    "${role2_release_spec}" \
    "${script_dir}/build_production_rescue.sh" \
    "${role2_output}"
check_production_role \
    rangelink_production_v5 \
    "${role3_release_spec}" \
    "${script_dir}/build_production_v5.sh" \
    "${role3_output}"

triad_command=(
    "${production_python}" -E -s -B
    "${script_dir}/verify_production_role_triad.py"
    --role1-release-spec "${role1_release_spec}"
    --role1-output "${role1_output}"
    --role2-release-spec "${role2_release_spec}"
    --role2-output "${role2_output}"
    --role3-release-spec "${role3_release_spec}"
    --role3-output "${role3_output}"
)
if (( explicit_output_mode )); then
    triad_command+=(--receipt-output "${triad_receipt_output}")
fi
"${triad_command[@]}"

cleanup_release_temp
trap - EXIT
printf '%s\n' 'Firmware size and Schema-3 production publication gates (roles 1/2/3): PASS'
