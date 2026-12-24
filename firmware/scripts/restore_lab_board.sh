#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 || "$1" != "--backup" || "$2" != /* || "$3" != "--confirm=RESTORE_ENTIRE_FLASH" || -z "$4" ]]; then
    printf 'Usage: %s --backup /absolute/path/to/board-backup.bin --confirm=RESTORE_ENTIRE_FLASH /dev/cu.usbserial-DEVICE\n' "$0" >&2
    exit 2
fi

script_dir="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
firmware_dir="$(cd -P "${script_dir}/.." && pwd -P)"
core_dir="${firmware_dir}/.integration-pio"
core_python="${core_dir}/penv/bin/python"
esptool_script="${core_dir}/packages/tool-esptoolpy/esptool.py"
backup="$2"
port="$4"

case "${port}" in
    /dev/cu.usbserial-*|/dev/ttyUSB*|/dev/ttyACM*) ;;
    *)
        printf 'Refusing unexpected serial-port path: %s\n' "${port}" >&2
        exit 3
        ;;
esac
if [[ -L "${backup}" || -L "${backup}.sha256" || ! -f "${backup}" || ! -f "${backup}.sha256" ||
      "$(wc -c < "${backup}" | tr -d ' ')" != "16777216" ]]; then
    printf '%s\n' 'A regular 16MiB backup and checksum are required.' >&2
    exit 4
fi
expected_checksum="$(awk 'NR == 1 { print $1 }' "${backup}.sha256")"
actual_checksum="$(shasum -a 256 "${backup}" | awk '{ print $1 }')"
if [[ ! "${expected_checksum}" =~ ^[0-9a-f]{64}$ ||
      "${actual_checksum}" != "${expected_checksum}" ]]; then
    printf '%s\n' 'Backup checksum verification failed.' >&2
    exit 4
fi
printf '%s\n' 'Board backup: verified'
if [[ ! -x "${core_python}" || ! -f "${esptool_script}" ]]; then
    printf '%s\n' 'The isolated PlatformIO esptool runtime is missing.' >&2
    exit 5
fi

"${core_python}" "${esptool_script}" \
    --chip esp32 --port "${port}" --baud 115200 \
    write-flash 0x0 "${backup}"
printf '%s\n' 'Original 16MiB flash restored. No eFuse was changed.'
