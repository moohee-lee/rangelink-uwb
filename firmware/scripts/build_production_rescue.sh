#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RANGELINK_PRODUCTION_ENV=rangelink_production_rescue \
    exec "${script_dir}/build_production.sh" "$@"
