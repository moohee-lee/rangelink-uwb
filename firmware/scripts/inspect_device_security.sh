#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
    printf 'Usage: %s /dev/ttyDEVICE\n' "$0" >&2
    exit 2
fi

device_port="$1"
pio_command="${PIO:-pio}"

# These esptool operations are read-only. This helper never writes flash,
# provisions a key, burns an eFuse, or prints application/NVS contents.
"${pio_command}" pkg exec --package tool-esptoolpy -- \
    esptool.py --chip esp32 --port "${device_port}" flash_id
"${pio_command}" pkg exec --package tool-esptoolpy -- \
    esptool.py --chip esp32 --port "${device_port}" get_security_info
"${pio_command}" pkg exec --package tool-esptoolpy -- \
    espefuse.py --chip esp32 --port "${device_port}" summary
