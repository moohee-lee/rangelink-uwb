#!/usr/bin/env bash
# Create or update every custom capability used by a prepared Edge driver.
set -euo pipefail

if [[ $# -ne 2 || -z "$1" || -z "$2" ]]; then
    printf 'Usage: %s NAMESPACE PREPARED_EDGE_BUILD_DIR\n' "$0" >&2
    exit 2
fi
namespace="$1"
build="$2"

manifest_namespace="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["namespace"])' \
    "${build}/BUILD-MANIFEST.json")"
if [[ "${manifest_namespace}" != "${namespace}" ]]; then
    printf 'Prepared driver uses namespace %s, not %s. Run prepare_driver.py again.\n' \
        "${manifest_namespace}" "${namespace}" >&2
    exit 3
fi

names="$(grep -h -o -E "id: ${namespace}\.[A-Za-z0-9]+" "${build}"/driver/profiles/*.yml |
    sed "s/^id: ${namespace}\.//" | sort -u)"
if [[ -z "${names}" ]]; then
    printf '%s\n' 'No custom capabilities found in the prepared profiles.' >&2
    exit 4
fi

for name in ${names}; do
    dir="${build}/capabilities/${name}"
    id="${namespace}.${name}"
    printf '== %s\n' "${id}"
    if smartthings capabilities "${id}" --capability-version 1 --json >/dev/null 2>&1; then
        smartthings capabilities:update "${id}" --capability-version 1 \
            --input "${dir}/definition.json" --json >/dev/null
    else
        smartthings capabilities:create --namespace "${namespace}" \
            --input "${dir}/definition.json" --json >/dev/null
    fi
    if smartthings capabilities:presentation "${id}" --capability-version 1 --json >/dev/null 2>&1; then
        smartthings capabilities:presentation:update "${id}" --capability-version 1 \
            --input "${dir}/presentation.json" --json >/dev/null
    else
        smartthings capabilities:presentation:create "${id}" --capability-version 1 \
            --input "${dir}/presentation.json" --json >/dev/null
    fi
    for language in "${dir}"/translations/*.json; do
        smartthings capabilities:translations:upsert "${id}" --capability-version 1 \
            --language NONE --input "${language}" --json >/dev/null
    done
done

printf '%s\n' 'RangeLink capabilities: PASS'
