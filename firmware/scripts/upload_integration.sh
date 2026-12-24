#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 5 || "$1" != "--kit" || -z "$2" || "$3" != "--backup" || "$4" != /* || -z "$5" ]]; then
    printf 'Usage: %s --kit /absolute/path/to/integration-kit --backup /absolute/path/to/board-backup.bin /dev/cu.usbserial-DEVICE\n' "$0" >&2
    exit 2
fi

script_dir="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
firmware_dir="$(cd -P "${script_dir}/.." && pwd -P)"
repository_dir="$(cd -P "${firmware_dir}/.." && pwd -P)"
kit="$(cd -P "$2" && pwd -P)"
backup="$4"
port="$5"
python_command="${repository_dir}/.venv/bin/python"
pio_command="${repository_dir}/.venv/bin/pio"
core_dir="${firmware_dir}/.integration-pio"
core_python="${core_dir}/penv/bin/python"
esptool_script="${core_dir}/packages/tool-esptoolpy/esptool.py"
sdkconfig_input="${core_dir}/integration-input/$(basename "${kit}")/sdkconfig.integration"

case "${port}" in
    /dev/cu.usbserial-*|/dev/ttyUSB*|/dev/ttyACM*) ;;
    *)
        printf 'Refusing unexpected serial-port path: %s\n' "${port}" >&2
        exit 3
        ;;
esac
if [[ -L "${backup}" || -L "${backup}.sha256" || ! -f "${backup}" || ! -f "${backup}.sha256" ||
      "$(wc -c < "${backup}" | tr -d ' ')" != "16777216" ]]; then
    printf '%s\n' 'A regular 16MiB pre-upload backup and checksum are required.' >&2
    exit 4
fi
expected_checksum="$(awk 'NR == 1 { print $1 }' "${backup}.sha256")"
actual_checksum="$(shasum -a 256 "${backup}" | awk '{ print $1 }')"
if [[ ! "${expected_checksum}" =~ ^[0-9a-f]{64}$ ||
      "${actual_checksum}" != "${expected_checksum}" ]]; then
    printf '%s\n' 'Pre-upload backup checksum verification failed.' >&2
    exit 4
fi
printf '%s\n' 'Pre-upload board backup: verified'

"${python_command}" "${script_dir}/prepare_integration_kit.py" validate "${kit}"
"${script_dir}/build_integration.sh" "${kit}"

export RANGELINK_INTEGRATION_KIT="${kit}"
export RANGELINK_INTEGRATION_UPLOAD_ACK=ERASE_AND_FLASH_LAB_BOARD
export SDKCONFIG_DEFAULTS="${kit}/generated/sdkconfig.integration.defaults"
export PLATFORMIO_CORE_DIR="${core_dir}"
export PLATFORMIO_BUILD_DIR="${firmware_dir}/.pio/build"
export UV_CACHE_DIR="${core_dir}/uv-cache"
export RANGELINK_INTEGRATION_SDKCONFIG="${sdkconfig_input}"

"${pio_command}" run -d "${firmware_dir}" -e rangelink_integration \
    -t upload --upload-port "${port}"
if [[ ! -x "${core_python}" || ! -f "${esptool_script}" ]]; then
    printf '%s\n' 'The isolated PlatformIO esptool runtime is missing.' >&2
    exit 5
fi
"${core_python}" "${esptool_script}" \
    --chip esp32 --port "${port}" --baud 115200 \
    write_flash 0x830000 "${kit}/private/integration-rangelink-nvs.bin"

printf '%s\n' 'Integration firmware and disposable NVS uploaded.'
printf '%s\n' 'No eFuse was changed. Hold BOOT for at least 12 seconds to open Wi-Fi setup.'
