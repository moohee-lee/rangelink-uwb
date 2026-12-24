#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 || "$1" != /* || -z "$2" ]]; then
    printf 'Usage: %s /absolute/path/to/board-backup.bin /dev/cu.usbserial-DEVICE\n' "$0" >&2
    exit 2
fi

script_dir="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
firmware_dir="$(cd -P "${script_dir}/.." && pwd -P)"
repository_dir="$(cd -P "${firmware_dir}/.." && pwd -P)"
core_dir="${firmware_dir}/.integration-pio"
core_python="${core_dir}/penv/bin/python"
esptool_script="${core_dir}/packages/tool-esptoolpy/esptool.py"
output="$1"
port="$2"

case "${port}" in
    /dev/cu.usbserial-*|/dev/ttyUSB*|/dev/ttyACM*) ;;
    *)
        printf 'Refusing unexpected serial-port path: %s\n' "${port}" >&2
        exit 3
        ;;
esac
if [[ -e "${output}" || -L "${output}" || -e "${output}.sha256" || -L "${output}.sha256" ]]; then
    printf 'Refusing to overwrite a backup or checksum: %s\n' "${output}" >&2
    exit 4
fi
if [[ ! -d "$(dirname "${output}")" || ! -x "${core_python}" || ! -f "${esptool_script}" ]]; then
    printf '%s\n' 'Build the integration image first and use an existing output directory.' >&2
    exit 5
fi

umask 077
"${core_python}" "${esptool_script}" \
    --chip esp32 --port "${port}" --baud 230400 \
    read-flash --no-progress 0x0 0x1000000 "${output}"
if [[ "$(wc -c < "${output}" | tr -d ' ')" != "16777216" ]]; then
    printf '%s\n' 'Backup size verification failed.' >&2
    exit 6
fi
chmod 600 "${output}"
shasum -a 256 "${output}" > "${output}.sha256"
chmod 600 "${output}.sha256"
printf 'Board backup: %s\n' "${output}"
printf 'Checksum: %s\n' "${output}.sha256"
