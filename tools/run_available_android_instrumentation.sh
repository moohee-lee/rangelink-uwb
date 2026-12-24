#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_dir="$(cd "${script_dir}/.." && pwd)"

if ! command -v adb >/dev/null 2>&1; then
    printf '%s\n' \
        '[SKIP external gate] Android instrumentation: adb is not installed or not on PATH'
    exit 0
fi

device_serials=()
while IFS= read -r serial; do
    device_serials+=("${serial}")
done < <(adb devices | awk 'NR > 1 && $2 == "device" { print $1 }')

connected_devices="${#device_serials[@]}"
if [[ "${connected_devices}" == "0" ]]; then
    printf '%s\n' \
        '[SKIP external gate] Android instrumentation: no authorized adb device is connected'
    exit 0
fi

printf 'Android instrumentation: running both flavors on %s authorized device(s)\n' \
    "${connected_devices}"

prepare_devices() {
    # Espresso requires a focused application window. A connected physical
    # phone may be awake but still have a keyguard-owned/no-focus window, which
    # produces RootViewWithoutFocusException before any assertion runs. Prepare
    # every authorized target before each flavor because installation and the
    # first test suite can exceed the screen timeout. This does not bypass a
    # credential-protected keyguard; tests still fail if it remains locked.
    for serial in "${device_serials[@]}"; do
        adb -s "${serial}" shell input keyevent 224 >/dev/null
        adb -s "${serial}" shell wm dismiss-keyguard >/dev/null || true
        adb -s "${serial}" shell input keyevent 82 >/dev/null
    done
}

cd "${repository_dir}/android"
prepare_devices
./gradlew connectedProductionDebugAndroidTest
prepare_devices
./gradlew connectedDiagnosticDebugAndroidTest
