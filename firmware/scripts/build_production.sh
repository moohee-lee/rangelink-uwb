#!/usr/bin/env bash
set -euo pipefail
umask 077

initial_script_dir="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=production_temp_root.sh
source "${initial_script_dir}/production_temp_root.sh"

if [[ -z "${RANGELINK_BUILD_BOOTSTRAP_ROOT:-}" ]]; then
    bootstrap_root="$(rangelink_make_private_temp_directory \
        rangelink-build-bootstrap)"
    cleanup_build_bootstrap() {
        chmod -R u+w "${bootstrap_root}" 2>/dev/null || true
        rm -rf -- "${bootstrap_root}"
    }
    trap cleanup_build_bootstrap EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    bootstrap_scripts="${bootstrap_root}/repository/firmware/scripts"
    mkdir -m 700 -- "${bootstrap_root}/repository"
    mkdir -m 700 -- "${bootstrap_root}/repository/firmware"
    mkdir -m 700 -- "${bootstrap_scripts}"
    bootstrap_files=(
        build_production.sh
        factory_dry_run_common.py
        ninja_deps_v4.py
        ota_release_common.py
        product_trust_anchor.py
        production_build_contract.py
        production_temp_root.sh
    )
    for name in "${bootstrap_files[@]}"; do
        cp -- "${initial_script_dir}/${name}" "${bootstrap_scripts}/${name}"
        chmod 500 "${bootstrap_scripts}/${name}"
    done
    bootstrap_status=0
    if env \
        PYTHONDONTWRITEBYTECODE=1 \
        RANGELINK_BUILD_BOOTSTRAP_ROOT="${bootstrap_root}" \
        RANGELINK_BUILD_SOURCE_SCRIPT_DIR="${initial_script_dir}" \
        RANGELINK_PRODUCTION_REPOSITORY_ROOT="$(cd -P "${initial_script_dir}/../.." && pwd -P)" \
        bash "${bootstrap_scripts}/build_production.sh" "$@"; then
        bootstrap_status=0
    else
        bootstrap_status=$?
    fi
    exit "${bootstrap_status}"
fi

bootstrap_root="$(cd -P "${RANGELINK_BUILD_BOOTSTRAP_ROOT}" && pwd -P)"
bootstrap_script_dir="${bootstrap_root}/repository/firmware/scripts"
if [[ "$(realpath "${BASH_SOURCE[0]}")" != \
      "$(realpath "${bootstrap_script_dir}/build_production.sh")" ||
      -z "${RANGELINK_BUILD_SOURCE_SCRIPT_DIR:-}" ]]; then
    printf '%s\n' 'production build bootstrap identity is invalid' >&2
    exit 2
fi

if [[ $# -ne 4 || "$1" != "--release-spec" || -z "$2" ||
      "$3" != "--output-dir" || -z "$4" ]]; then
    printf '사용법: %s --release-spec /secure/release-spec.json --output-dir /secure/build/release-id\n' "$0" >&2
    printf '%s\n' 'production 빌드는 canonical release spec 없이 실행할 수 없습니다.' >&2
    exit 2
fi
release_spec="$2"
output_dir="$4"

script_dir="$(cd -P "${RANGELINK_BUILD_SOURCE_SCRIPT_DIR}" && pwd -P)"
firmware_dir="$(cd -P "${script_dir}/.." && pwd -P)"
repository_dir="$(cd -P "${firmware_dir}/.." && pwd -P)"
if [[ "${RANGELINK_PRODUCTION_REPOSITORY_ROOT:-}" != "${repository_dir}" ]]; then
    printf '%s\n' 'production repository-root binding is invalid' >&2
    exit 2
fi

pio_core_root="${RANGELINK_PLATFORMIO_CORE_ROOT:-${XDG_CACHE_HOME:-${HOME}/.cache}/rangelink-platformio}"
production_environment="${RANGELINK_PRODUCTION_ENV:-rangelink_production}"
case "${production_environment}" in
    rangelink_production) stack_image_role=1 ;;
    rangelink_production_rescue) stack_image_role=2 ;;
    rangelink_production_v5) stack_image_role=3 ;;
    *)
        printf '허용되지 않은 production 환경: %s\n' "${production_environment}" >&2
        exit 4
        ;;
esac
# All production roles are release-spec-bound products of one audited
# PlatformIO/package authority. Environment-specific cores would allow the
# roles to drift while still appearing individually pinned.
production_core_dir="${pio_core_root}/rangelink_production"
pio_command="${production_core_dir}/penv/bin/pio"
python_command="${production_core_dir}/penv/bin/python"
if [[ ! -x "${pio_command}" ]]; then
    printf '%s\n' '감사 가능한 production PlatformIO core/penv/bin/pio가 없습니다. locked toolchain을 먼저 프로비저닝하십시오.' >&2
    exit 3
fi
if [[ ! -x "${python_command}" ]]; then
    printf '%s\n' '감사 대상 production PlatformIO core의 Python interpreter가 없습니다.' >&2
    exit 3
fi
if [[ -n "${PYTHON:-}" && "$(realpath "${PYTHON}")" != "$(realpath "${python_command}")" ]]; then
    printf '%s\n' 'PYTHON override는 감사 대상 production core interpreter와 정확히 같아야 합니다.' >&2
    exit 3
fi
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONINSPECT
export PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1
# `-E -s -B` ignores Python environment/user-site injection and bytecode writes
# while retaining only the explicitly selected sealed script directory for its
# sibling imports. Python 3.14 `-I` removes that directory and is unusable here.
python_runner=("${python_command}" -E -s -B)
if [[ -n "${PIO:-}" && "$(realpath "${PIO}")" != "$(realpath "${pio_command}")" ]]; then
    printf '%s\n' 'PIO override는 감사 대상 production core의 launcher와 정확히 같아야 합니다.' >&2
    exit 3
fi
"${python_runner[@]}" \
    "${bootstrap_script_dir}/production_build_contract.py" \
    preflight-output \
    --output-dir "${output_dir}" \
    >/dev/null
release_temp_dir="$(rangelink_make_private_temp_directory \
    rangelink-production-build)"
cleanup_release_temp() {
    chmod -R u+w "${release_temp_dir}" 2>/dev/null || true
    rm -rf -- "${release_temp_dir}"
}
trap cleanup_release_temp EXIT
generated_platformio="${release_temp_dir}/platformio.ini"
generated_sdkconfig="${release_temp_dir}/sdkconfig.production"
generated_product_trust_anchor_header="${release_temp_dir}/generated_product_trust_anchor.h"
isolated_build_root="${release_temp_dir}/pio-build"
source_manifest="${release_temp_dir}/source-input-manifest.json"
toolchain_manifest="${release_temp_dir}/resolved-toolchain-manifest.json"
build_context="${release_temp_dir}/build-context.json"
source_snapshot_root="${release_temp_dir}/source-snapshot"
build_workspace_root="${release_temp_dir}/build-workspace"
phase_contract="${release_temp_dir}/production-scons-phase-contract.json"
phase_evidence_dir="${release_temp_dir}/scons-evidence"
phase_temporary_dir="${release_temp_dir}/scons-tmp"
phase_child_home="${release_temp_dir}/scons-home"
stack_evidence_dir="${release_temp_dir}/production-stack-evidence"
stack_report="${release_temp_dir}/production-stack-report.json"
mkdir -m 700 -- "${isolated_build_root}" "${source_snapshot_root}" \
    "${build_workspace_root}" "${phase_evidence_dir}" \
    "${phase_temporary_dir}" "${phase_child_home}"

context_stdout="${release_temp_dir}/context.stdout"
if "${python_runner[@]}" "${bootstrap_script_dir}/production_build_contract.py" context \
        --repository-root "${repository_dir}" \
        --isolated-build-root "${isolated_build_root}" \
        --source-snapshot-root "${source_snapshot_root}" \
        --build-workspace-root "${build_workspace_root}" \
        --platformio-executable "${pio_command}" \
        --platformio-core-dir "${production_core_dir}" \
        --package-lock "${firmware_dir}/dependencies.lock" \
        --source-manifest-output "${source_manifest}" \
        --toolchain-manifest-output "${toolchain_manifest}" \
        --context-output "${build_context}" \
        >"${context_stdout}"; then
    :
else
    context_status=$?
    exit "${context_status}"
fi
context_fields=()
while IFS= read -r value; do
    context_fields+=("${value}")
done <"${context_stdout}"
if [[ ${#context_fields[@]} -ne 2 ]]; then
    printf '%s\n' 'production build invocation capture failed' >&2
    exit 5
fi
sealed_script_dir="${source_snapshot_root}/firmware/scripts"
"${python_runner[@]}" "${sealed_script_dir}/production_build_contract.py" bootstrap-check \
    --bootstrap-root "${bootstrap_root}" \
    --source-snapshot-root "${source_snapshot_root}" \
    >/dev/null
configure_stdout="${release_temp_dir}/configure.stdout"
if "${python_runner[@]}" "${sealed_script_dir}/production_build_contract.py" configure \
        --release-spec "${release_spec}" \
        --expected-environment "${production_environment}" \
        --base-platformio "${source_snapshot_root}/firmware/platformio.ini" \
        --base-sdkconfig "${source_snapshot_root}/firmware/sdkconfig.defaults" \
        --isolated-build-root "${isolated_build_root}" \
        --output-platformio "${generated_platformio}" \
        --output-sdkconfig "${generated_sdkconfig}" \
        --output-product-trust-anchor-header "${generated_product_trust_anchor_header}" \
        >"${configure_stdout}"; then
    :
else
    configure_status=$?
    exit "${configure_status}"
fi
release_fields=()
while IFS= read -r value; do
    release_fields+=("${value}")
done <"${configure_stdout}"
if [[ ${#release_fields[@]} -ne 3 ||
      "${release_fields[0]}" != "${production_environment}" ]]; then
    printf '%s\n' 'release spec build-input derivation failed' >&2
    exit 6
fi

# Both signed roles use this one audited package/core authority.  The release
# spec selects the role-specific PlatformIO environment and version contract.
printf 'Production PlatformIO core: %s\n' "${production_core_dir}"
printf 'Release contract: env=%s software=%s secure=%s\n' \
    "${release_fields[0]}" "${release_fields[1]}" "${release_fields[2]}"
printf 'Build invocation: nonce=%s policy=%s\n' \
    "${context_fields[0]}" "${context_fields[1]}"
# The sealed source snapshot is the evidence authority and is never handed to
# PlatformIO. The build receives only a disposable private byte-for-byte copy.
build_project_dir="${build_workspace_root}/firmware"
build_directory="${isolated_build_root}/${production_environment}"
mkdir -m 700 -- "${build_directory}"
"${python_runner[@]}" \
    "${sealed_script_dir}/create_production_scons_phase_contract.py" \
    --repository-root "${repository_dir}" \
    --platformio-core-dir "${production_core_dir}" \
    --project-directory "${build_project_dir}" \
    --build-root "${build_directory}" \
    --temporary-directory "${phase_temporary_dir}" \
    --evidence-directory "${phase_evidence_dir}" \
    --writable-input-root "${release_temp_dir}" \
    --child-home "${phase_child_home}" \
    --release-spec "${release_spec}" \
    --build-context "${build_context}" \
    --source-manifest "${source_manifest}" \
    --toolchain-manifest "${toolchain_manifest}" \
    --output "${phase_contract}" \
    >/dev/null

# Read back the contract rather than re-deriving SOURCE_DATE_EPOCH in shell.
# The hook validates the same canonical file before any build action executes.
phase_environment_stdout="${release_temp_dir}/phase-environment.stdout"
if "${python_runner[@]}" -c '
import json
import pathlib
import sys
keys = ("HOME", "LANG", "LC_ALL", "PATH", "PYTHONHASHSEED",
        "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE",
        "SOURCE_DATE_EPOCH", "TMPDIR", "TZ",
        "IDF_COMPONENT_CHECK_NEW_VERSION",
        "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS",
        "IDF_COMPONENT_STRICT_CHECKSUM",
        "IDF_COMPONENT_REGISTRY_URL",
        "IDF_COMPONENT_STORAGE_URL")
value = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
child = value.get("childEnvironment")
if not isinstance(child, dict) or set(child) != set(keys):
    raise SystemExit("phase child environment schema differs")
for key in keys:
    item = child[key]
    if not isinstance(item, str) or not item or "\n" in item or "\r" in item:
        raise SystemExit("phase child environment value is invalid")
    print(item)
' "${phase_contract}" >"${phase_environment_stdout}"; then
    :
else
    phase_environment_status=$?
    exit "${phase_environment_status}"
fi
phase_environment_fields=()
while IFS= read -r value; do
    phase_environment_fields+=("${value}")
done <"${phase_environment_stdout}"
if [[ ${#phase_environment_fields[@]} -ne 15 ||
      "${phase_environment_fields[0]}" != "${phase_child_home}" ||
      "${phase_environment_fields[1]}" != C ||
      "${phase_environment_fields[2]}" != C ||
      "${phase_environment_fields[3]}" != /usr/bin:/bin ||
      "${phase_environment_fields[4]}" != 0 ||
      "${phase_environment_fields[5]}" != 1 ||
      "${phase_environment_fields[6]}" != 1 ||
      ! "${phase_environment_fields[7]}" =~ ^[1-9][0-9]*$ ||
      "${phase_environment_fields[8]}" != "${phase_temporary_dir}" ||
      "${phase_environment_fields[9]}" != UTC ||
      "${phase_environment_fields[10]}" != 0 ||
      "${phase_environment_fields[11]}" != 0 ||
      "${phase_environment_fields[12]}" != 0 ||
      "${phase_environment_fields[13]}" != "http://127.0.0.1:9/" ||
      "${phase_environment_fields[14]}" != "http://127.0.0.1:9/" ]]; then
    printf '%s\n' 'production SCons child environment differs from its exact contract' >&2
    exit 7
fi
phase_environment=(
    "HOME=${phase_environment_fields[0]}"
    "LANG=${phase_environment_fields[1]}"
    "LC_ALL=${phase_environment_fields[2]}"
    "PATH=${phase_environment_fields[3]}"
    "PYTHONHASHSEED=${phase_environment_fields[4]}"
    "PYTHONDONTWRITEBYTECODE=${phase_environment_fields[5]}"
    "PYTHONNOUSERSITE=${phase_environment_fields[6]}"
    "SOURCE_DATE_EPOCH=${phase_environment_fields[7]}"
    "TMPDIR=${phase_environment_fields[8]}"
    "TZ=${phase_environment_fields[9]}"
    "IDF_COMPONENT_CHECK_NEW_VERSION=${phase_environment_fields[10]}"
    "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS=${phase_environment_fields[11]}"
    "IDF_COMPONENT_STRICT_CHECKSUM=${phase_environment_fields[12]}"
    "IDF_COMPONENT_REGISTRY_URL=${phase_environment_fields[13]}"
    "IDF_COMPONENT_STORAGE_URL=${phase_environment_fields[14]}"
)

network_runner=()
case "$(/usr/bin/uname -s)" in
    Darwin)
        if [[ ! -x /usr/bin/sandbox-exec ]]; then
            printf '%s\n' 'network-denied macOS production runner is unavailable' >&2
            exit 7
        fi
        network_runner=(
            /usr/bin/sandbox-exec
            -p
            '(version 1) (allow default) (deny network*)'
        )
        ;;
    Linux)
        if [[ ! -x /usr/bin/unshare ]]; then
            printf '%s\n' 'network-denied Linux production runner is unavailable' >&2
            exit 7
        fi
        network_runner=(/usr/bin/unshare --net --)
        ;;
    *)
        printf '%s\n' 'unsupported production network sandbox platform' >&2
        exit 7
        ;;
esac
"${python_runner[@]}" "${sealed_script_dir}/production_build_contract.py" root-check \
    --isolated-build-root "${isolated_build_root}" \
    --build-context "${build_context}" \
    --phase before-platformio \
    >/dev/null
# PlatformIO's default project-checksum initialization removes and recreates a
# fresh build_dir, which would invalidate the inode captured above.  Auto-clean
# is unnecessary here because context capture required an empty private root;
# the terminal inventory and post-build identity checks remain fail-closed.
"${network_runner[@]}" /usr/bin/env -i \
    "${phase_environment[@]}" \
    "PLATFORMIO_CORE_DIR=${production_core_dir}" \
    "RANGELINK_SCONS_PHASE_CONTRACT=${phase_contract}" \
    "${pio_command}" run -v \
    --disable-auto-clean \
    -d "${build_project_dir}" \
    -c "${generated_platformio}" \
    -e "${production_environment}"

if post_terminal_digest="$(
    "${python_runner[@]}" \
        "${sealed_script_dir}/production_build_contract.py" \
        build-root-digest \
        --isolated-build-root "${isolated_build_root}" \
        --build-context "${build_context}"
)"; then
    :
else
    digest_status=$?
    exit "${digest_status}"
fi
stack_execution_trace="${phase_evidence_dir}/scons-execution/scons-execution.jsonl"
stack_contract="${source_snapshot_root}/firmware/contracts/production-stack-role${stack_image_role}-v2.json"
# Replay only the exact compiler actions authenticated by the terminal SCons
# JSONL. The evidence directory is outside the build root, while the later
# build-root digest comparison proves the trace and generated headers did not
# change between this gate and full SCons evidence validation.
"${network_runner[@]}" /usr/bin/env -i \
    "${phase_environment[@]}" \
    "${python_runner[@]}" \
    "${sealed_script_dir}/capture_production_stack_evidence.py" \
    --execution-trace "${stack_execution_trace}" \
    --project-root "${build_project_dir}" \
    --output "${stack_evidence_dir}" \
    --role "${stack_image_role}" \
    --source-manifest "${source_manifest}" \
    --toolchain-manifest "${toolchain_manifest}" \
    --build-context "${build_context}" \
    --release-spec "${release_spec}" \
    --generated-sdkconfig "${generated_sdkconfig}" \
    >/dev/null
if "${network_runner[@]}" /usr/bin/env -i \
        "${phase_environment[@]}" \
        "${python_runner[@]}" \
        "${sealed_script_dir}/check_production_stack_budget.py" \
        --evidence "${stack_evidence_dir}" \
        --contract "${stack_contract}" \
        --project-root "${build_project_dir}" \
        --execution-trace "${stack_execution_trace}" \
        --source-manifest "${source_manifest}" \
        --toolchain-manifest "${toolchain_manifest}" \
        --build-context "${build_context}" \
        --release-spec "${release_spec}" \
        --generated-sdkconfig "${generated_sdkconfig}" \
        --report "${stack_report}" \
        >/dev/null; then
    :
else
    stack_check_status=$?
    # The release remains denied.  Emit exact, authenticated policy candidates
    # to stderr so the caller can capture them in a separate 0600 log and
    # manually review the next contract revision.  The helper and derivation
    # both come from this sealed source snapshot; no release/output artifact is
    # written, and even a failed derivation preserves the checker status.
    if "${sealed_script_dir}/emit_production_stack_derivation.sh" \
            "${stack_check_status}" \
            "${network_runner[@]}" /usr/bin/env -i \
            "${phase_environment[@]}" \
            "${python_runner[@]}" \
            "${sealed_script_dir}/derive_production_stack_contract.py" \
            --evidence "${stack_evidence_dir}" \
            --contract "${stack_contract}" \
            --project-root "${build_project_dir}" \
            --execution-trace "${stack_execution_trace}" \
            --source-manifest "${source_manifest}" \
            --toolchain-manifest "${toolchain_manifest}" \
            --build-context "${build_context}" \
            --release-spec "${release_spec}" \
            --generated-sdkconfig "${generated_sdkconfig}"; then
        :
    else
        derivation_wrapper_status=$?
        if [[ "${derivation_wrapper_status}" -ne "${stack_check_status}" ]]; then
            printf 'stack derivation wrapper status mismatch: checker=%s wrapper=%s\n' \
                "${stack_check_status}" "${derivation_wrapper_status}" >&2
        fi
    fi
    exit "${stack_check_status}"
fi
printf 'Production stack gate: PASS (role=%s, report=%s)\n' \
    "${stack_image_role}" "${stack_report}"
esptool_command="${production_core_dir}/penv/bin/esptool"
if [[ ! -x "${esptool_command}" ]]; then
    printf '%s\n' '감사 대상 production PlatformIO core의 esptool을 찾을 수 없습니다.' >&2
    exit 7
fi
"${python_runner[@]}" "${sealed_script_dir}/production_build_contract.py" validate \
    --release-spec "${release_spec}" \
    --expected-environment "${production_environment}" \
    --isolated-build-root "${isolated_build_root}" \
    --generated-platformio "${generated_platformio}" \
    --generated-sdkconfig "${generated_sdkconfig}" \
    --generated-product-trust-anchor-header "${generated_product_trust_anchor_header}" \
    --build-context "${build_context}" \
    --source-manifest "${source_manifest}" \
    --toolchain-manifest "${toolchain_manifest}" \
    --source-snapshot-root "${source_snapshot_root}" \
    --build-workspace-root "${build_workspace_root}" \
    --platformio-executable "${pio_command}" \
    --platformio-core-dir "${production_core_dir}" \
    --package-lock "${source_snapshot_root}/firmware/dependencies.lock" \
    --esptool-executable "${esptool_command}" \
    --phase-evidence-dir "${phase_evidence_dir}" \
    --output-dir "${output_dir}" \
    >/dev/null

if post_validation_digest="$(
    "${python_runner[@]}" \
        "${sealed_script_dir}/production_build_contract.py" \
        build-root-digest \
        --isolated-build-root "${isolated_build_root}" \
        --build-context "${build_context}"
)"; then
    :
else
    digest_status=$?
    exit "${digest_status}"
fi
if [[ "${post_validation_digest}" != "${post_terminal_digest}" ]]; then
    printf '%s\n' 'production build root changed after the terminal SCons barrier' >&2
    exit 8
fi

printf 'Production firmware build: PASS (%s, output=%s, build-only; 보드에는 기록하지 않음)\n' \
    "${production_environment}" "${output_dir}"
