#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
dependency_dir="${firmware_dir}/.deps/Makerfabs-ESP32-UWB-DW3000"
revision="9d449b8bdb07f464791cf09ec3b36aeb3c4f6595"

if [[ ! -d "${dependency_dir}/.git" ]]; then
    mkdir -p "${firmware_dir}/.deps"
    git clone https://github.com/Makerfabs/Makerfabs-ESP32-UWB-DW3000.git "${dependency_dir}"
fi

git -C "${dependency_dir}" fetch --quiet origin "${revision}"
git -C "${dependency_dir}" checkout --quiet "${revision}"

echo "DW3000 dependency ready at ${dependency_dir}/Dw3000"
