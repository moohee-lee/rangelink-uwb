#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_dir="$(cd "${script_dir}/../.." && pwd)"

if [[ -n "${PYTHON:-}" ]]; then
    python_command="${PYTHON}"
elif [[ -x "${repository_dir}/.venv/bin/python" ]]; then
    python_command="${repository_dir}/.venv/bin/python"
else
    python_command="python3"
fi

cd "${repository_dir}"
"${python_command}" -m unittest -v \
    firmware.scripts.tests.test_device_production_readback
