#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
    printf 'Usage: %s /absolute/path/to/integration-kit\n' "$0" >&2
    exit 2
fi

script_dir="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
firmware_dir="$(cd -P "${script_dir}/.." && pwd -P)"
repository_dir="$(cd -P "${firmware_dir}/.." && pwd -P)"
kit="$(cd -P "$1" && pwd -P)"
python_command="${repository_dir}/.venv/bin/python"
pio_command="${repository_dir}/.venv/bin/pio"
core_dir="${firmware_dir}/.integration-pio"
gradle_home="${repository_dir}/.gradle-integration"
sdkconfig_input="${core_dir}/integration-input/$(basename "${kit}")/sdkconfig.integration"

if [[ ! -x "${python_command}" || ! -x "${pio_command}" ]]; then
    printf '%s\n' 'Run the repository Python environment setup first.' >&2
    exit 3
fi

"${python_command}" "${script_dir}/prepare_integration_kit.py" validate "${kit}"
export RANGELINK_INTEGRATION_KIT="${kit}"
export SDKCONFIG_DEFAULTS="${kit}/generated/sdkconfig.integration.defaults"
export PLATFORMIO_CORE_DIR="${core_dir}"
export PLATFORMIO_BUILD_DIR="${firmware_dir}/.pio/build"
export UV_CACHE_DIR="${core_dir}/uv-cache"
export GRADLE_USER_HOME="${gradle_home}"
export RANGELINK_INTEGRATION_SDKCONFIG="${sdkconfig_input}"

mkdir -p "$(dirname "${sdkconfig_input}")"
"${python_command}" "${script_dir}/prepare_integration_sdkconfig.py" \
    --kit-defaults "${kit}/generated/sdkconfig.integration.defaults" \
    --runtime-defaults "${firmware_dir}/sdkconfig.defaults" \
    --output "${sdkconfig_input}"

dependency_dir="${firmware_dir}/.deps/Makerfabs-ESP32-UWB-DW3000"
dependency_revision="9d449b8bdb07f464791cf09ec3b36aeb3c4f6595"
if [[ ! -d "${dependency_dir}/.git" ||
      "$(git -C "${dependency_dir}" rev-parse HEAD 2>/dev/null || true)" != "${dependency_revision}" ]]; then
    "${script_dir}/fetch_dependencies.sh"
else
    printf 'DW3000 dependency already pinned at %s\n' "${dependency_revision}"
fi
"${pio_command}" run -d "${firmware_dir}" -e rangelink_integration -t clean
"${pio_command}" run -d "${firmware_dir}" -e rangelink_integration
"${python_command}" "${script_dir}/verify_integration_build.py" \
    "${firmware_dir}/.pio/build/rangelink_integration"

properties="${kit}/public/android-trust.properties"
manufacturer="$(awk -F= '$1 == "RANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64" {print substr($0, index($0, "=") + 1)}' "${properties}")"
product_ca="$(awk -F= '$1 == "RANGELINK_PRODUCT_CA_DER_BASE64" {print substr($0, index($0, "=") + 1)}' "${properties}")"
if [[ ! "${manufacturer}" =~ ^[A-Za-z0-9+/]+={0,2}$ ||
      ! "${product_ca}" =~ ^[A-Za-z0-9+/]+={0,2}$ ]]; then
    printf '%s\n' 'Integration Android trust properties are invalid.' >&2
    exit 4
fi

(
    cd "${repository_dir}/android"
    ./gradlew \
        -PRANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64="${manufacturer}" \
        -PRANGELINK_PRODUCT_CA_DER_BASE64="${product_ca}" \
        testIntegrationDebugUnitTest \
        assembleIntegrationDebug
)

printf '%s\n' 'RangeLink integration build: PASS (TEST ONLY - NOT FOR PRODUCTION)'
printf 'Firmware: %s\n' "${firmware_dir}/.pio/build/rangelink_integration/firmware.bin"
printf 'Android APK: %s\n' "${repository_dir}/android/app/build/outputs/apk/integration/debug/app-integration-debug.apk"
