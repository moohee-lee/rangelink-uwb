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

"${python_command}" -c \
    'import cryptography, esp_idf_nvs_partition_gen; from importlib.metadata import version; assert version("esp-idf-nvs-partition-gen") == "0.3.0"' \
    >/dev/null
cd "${repository_dir}"
"${python_command}" -m unittest -v \
    tools.tests.test_factory_provisioning \
    tools.tests.test_factory_identity_ledger
printf '%s\n' 'Factory provisioning host tests: PASS'
