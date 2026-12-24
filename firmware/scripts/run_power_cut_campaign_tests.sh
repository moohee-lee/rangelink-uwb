#!/usr/bin/env bash
set -euo pipefail
umask 077

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_dir="$(cd "${script_dir}/../.." && pwd)"

if [[ -n "${PYTHON:-}" ]]; then
    python_command="${PYTHON}"
elif [[ -x "${repository_dir}/.venv/bin/python" ]]; then
    python_command="${repository_dir}/.venv/bin/python"
else
    python_command="python3"
fi

pycache_root="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-power-cut-pycache.XXXXXX")"
cleanup() {
    rm -rf -- "${pycache_root}"
}
trap cleanup EXIT

cd "${repository_dir}"
PYTHONPYCACHEPREFIX="${pycache_root}" \
    "${python_command}" -m unittest -v \
    firmware.scripts.tests.test_power_cut_campaign
PYTHONPYCACHEPREFIX="${pycache_root}" \
    "${python_command}" -m py_compile \
    firmware/scripts/power_cut_campaign.py \
    firmware/scripts/tests/power_cut_fake_runner.py

printf '%s\n' \
    'Power-cut campaign host contract: PASS (25 tests + py_compile; hardware qualification remains external)'
